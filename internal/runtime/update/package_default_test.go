package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func packageDefaultSplitFixtureManager(t *testing.T) *Manager {
	t.Helper()
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	require.NoError(t, os.MkdirAll(share, 0700))
	require.NoError(t, os.MkdirAll(dir, 0700))
	metadata := filepath.Join(share, "release")
	require.NoError(t, os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600))
	return &Manager{metadata: metadata, dir: dir, log: nil, arch: "arm64"}
}

func markerContents(t *testing.T, m *Manager) (string, bool, error) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(m.metadata), "raw-only"))
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return string(b), true, nil
}

func TestPackageDefaultRawOnlyPreferencePersistence(t *testing.T) {
	m := packageDefaultSplitFixtureManager(t)
	marker := filepath.Join(filepath.Dir(m.metadata), "raw-only")
	got := m.Status().Preferences
	require.NotNil(t, got.MigrateToPackage, "historical absent marker did not enable migration preference: %+v", got)
	require.True(t, *got.MigrateToPackage, "historical absent marker did not enable migration preference: %+v", got)
	_, exists, err := markerContents(t, m)
	require.NoError(t, err, "status created raw-only marker")
	require.False(t, exists, "status created raw-only marker")

	// A schedule save with no migration field preserves the absent marker.
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
	_, exists, err = markerContents(t, m)
	require.NoError(t, err, "schedule save changed marker")
	require.False(t, exists, "schedule save changed marker")
	saved, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
	require.NoError(t, err, "preferences file duplicated migration state")
	require.NotContains(t, string(saved), "migrate_to_package", "preferences file duplicated migration state")

	// Explicit opt-out creates the marker beside the release record, not next to preferences.
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(false)}))
	contents, exists, err := markerContents(t, m)
	require.NoError(t, err, "opt-out marker")
	require.True(t, exists, "opt-out marker")
	require.Equal(t, "1\n", contents, "opt-out marker")
	_, err = os.Stat(filepath.Join(m.dir, "raw-only"))
	require.ErrorIs(t, err, os.ErrNotExist, "marker was placed beside preferences")
	saved, err = os.ReadFile(filepath.Join(m.dir, "preferences.json"))
	require.NoError(t, err, "opt-out duplicated migration state in preferences")
	require.NotContains(t, string(saved), "migrate_to_package", "opt-out duplicated migration state in preferences")
	got = m.Status().Preferences
	require.NotNil(t, got.MigrateToPackage, "status did not expose saved opt-out: %+v", got)
	require.False(t, *got.MigrateToPackage, "status did not expose saved opt-out: %+v", got)
	require.True(t, got.Enabled, "status did not expose saved opt-out: %+v", got)
	require.Equal(t, "04:30", got.Time, "status did not expose saved opt-out: %+v", got)

	restarted := &Manager{metadata: m.metadata, dir: m.dir, arch: "arm64"}
	got = restarted.Status().Preferences
	require.NotNil(t, got.MigrateToPackage, "opt-out did not survive restart: %+v", got)
	require.False(t, *got.MigrateToPackage, "opt-out did not survive restart: %+v", got)
	require.NoError(t, restarted.SetPreferences(Preferences{Enabled: true, Time: "05:00"}))
	contents, exists, err = markerContents(t, restarted)
	require.NoError(t, err, "schedule save did not preserve opt-out")
	require.True(t, exists, "schedule save did not preserve opt-out")
	require.Equal(t, "1\n", contents, "schedule save did not preserve opt-out")
	got = restarted.Status().Preferences
	require.NotNil(t, got.MigrateToPackage, "schedule save changed opt-out: %+v", got)
	require.False(t, *got.MigrateToPackage, "schedule save changed opt-out: %+v", got)
	require.Equal(t, "05:00", got.Time, "schedule save changed opt-out: %+v", got)

	// Re-enabling removes the marker and persists across another restart.
	require.NoError(t, restarted.SetPreferences(Preferences{Enabled: true, Time: "05:00", MigrateToPackage: preferenceBool(true)}))
	_, exists, err = markerContents(t, restarted)
	require.NoError(t, err, "re-enable left marker")
	require.False(t, exists, "re-enable left marker")
	reenabled := &Manager{metadata: m.metadata, dir: m.dir, arch: "arm64"}
	got = reenabled.Status().Preferences
	require.NotNil(t, got.MigrateToPackage, "re-enabled preference did not survive restart: %+v", got)
	require.True(t, *got.MigrateToPackage, "re-enabled preference did not survive restart: %+v", got)
	_, err = os.Stat(marker)
	require.ErrorIs(t, err, os.ErrNotExist, "marker path still exists")
}

func decodePackageDefaultLogWarnings(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var warnings []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var entry map[string]any
		require.NoError(t, json.Unmarshal(line, &entry), "decode log line %q", line)
		if entry["level"] == slog.LevelWarn.String() {
			warnings = append(warnings, entry)
		}
	}
	return warnings
}

func TestPackageDefaultConcurrentSetPreferencesAndStatus(t *testing.T) {
	m := packageDefaultSplitFixtureManager(t)
	pairs := []Preferences{
		{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(false)},
		{Enabled: false, Time: "05:45", MigrateToPackage: preferenceBool(true)},
	}
	require.NoError(t, m.SetPreferences(pairs[1]))
	markerPath := filepath.Join(filepath.Dir(m.metadata), "raw-only")
	readMarker := func() (string, bool, error) {
		raw, err := os.ReadFile(markerPath)
		if errors.Is(err, os.ErrNotExist) {
			return "", false, nil
		}
		if err != nil {
			return "", false, err
		}
		return string(raw), true, nil
	}
	const rounds = 33
	const readers = 4
	for round := 0; round < rounds; round++ {
		pair := pairs[round%2]
		errs := make(chan string, readers+1)
		var wg sync.WaitGroup
		wg.Add(readers + 1)
		go func(round int, pair Preferences) {
			defer wg.Done()
			if err := m.SetPreferences(pair); err != nil {
				errs <- fmt.Sprintf("round %d SetPreferences: %v", round, err)
				return
			}
			raw, exists, err := readMarker()
			wantExists := !*pair.MigrateToPackage
			if err != nil || exists != wantExists || (exists && raw != "1\n") {
				errs <- fmt.Sprintf("round %d marker = %q exists=%t err=%v, want exists=%t",
					round, raw, exists, err, wantExists)
			}
		}(round, pair)
		for range readers {
			go func(round int) {
				defer wg.Done()
				got := m.Status()
				if got.MigrationPreferenceError || !got.Available {
					errs <- fmt.Sprintf("round %d Status blocked: %+v", round, got)
					return
				}
				for _, want := range pairs {
					if samePreferenceValues(got.Preferences, want) {
						return
					}
				}
				errs <- fmt.Sprintf("round %d uncorrelated Status preferences: %+v", round, got.Preferences)
			}(round)
		}
		wg.Wait()
		close(errs)
		for msg := range errs {
			require.FailNow(t, msg)
		}
	}
	restarted := &Manager{metadata: m.metadata, dir: m.dir, arch: m.arch, log: m.log}
	got := restarted.Status()
	require.False(t, got.MigrationPreferenceError, "restarted final status = %+v, want %+v", got, pairs[0])
	require.True(t, got.Available, "restarted final status = %+v, want %+v", got, pairs[0])
	require.True(t, samePreferenceValues(got.Preferences, pairs[0]), "restarted final status = %+v, want %+v", got, pairs[0])
	raw, exists, err := readMarker()
	require.NoError(t, err, "restarted marker")
	require.True(t, exists, "restarted marker")
	require.Equal(t, "1\n", raw, "restarted marker")
}

func TestPackageDefaultFirstScheduleSaveCompensation(t *testing.T) {
	restoreSync := func(t *testing.T) {
		t.Helper()
		original := syncDir
		t.Cleanup(func() { syncDir = original })
	}
	assertNotEnabled := func(t *testing.T, m *Manager) {
		t.Helper()
		prefsPath := filepath.Join(m.dir, "preferences.json")
		_, err := os.Stat(prefsPath)
		require.ErrorIs(t, err, os.ErrNotExist, "failed first schedule save left %s visible", prefsPath)
		status := m.Status()
		require.False(t, status.Preferences.Enabled, "failed first schedule save left schedule enabled: %+v", status.Preferences)
		require.Equal(t, defaultTime, status.Preferences.Time, "failed first schedule save left schedule enabled: %+v", status.Preferences)
		calls := 0
		m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("unexpected release check after failed schedule save")
		})}
		now := time.Date(2026, 11, 7, 4, 0, 0, 0, time.Local)
		require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "scheduler requested a retry after failed first schedule save")
		require.Equal(t, 0, calls, "scheduler checked releases after failed first schedule save")
	}

	t.Run("initial_save_removes_published_schedule", func(t *testing.T) {
		restoreSync(t)
		m := packageDefaultSplitFixtureManager(t)
		marker := filepath.Join(filepath.Dir(m.metadata), "raw-only")
		saveErr := errors.New("injected first schedule directory sync failure")
		syncDir = func(d *os.File) error {
			if filepath.Clean(d.Name()) == filepath.Clean(m.dir) {
				if _, err := os.Lstat(filepath.Join(m.dir, "preferences.json")); err == nil {
					return saveErr
				}
			}
			return d.Sync()
		}
		err := m.SetPreferences(Preferences{Enabled: true, Time: "04:00", MigrateToPackage: preferenceBool(false)})
		require.ErrorIs(t, err, saveErr, "SetPreferences")
		contents, exists, err := markerContents(t, m)
		require.NoError(t, err, "failed first save created marker %q", contents)
		require.False(t, exists, "failed first save created marker %q", contents)
		_, err = os.Stat(marker)
		require.ErrorIs(t, err, os.ErrNotExist, "marker path exists after failed first save")
		assertNotEnabled(t, m)
	})

	t.Run("preserves_original_and_rollback_errors", func(t *testing.T) {
		restoreSync(t)
		m := packageDefaultSplitFixtureManager(t)
		saveErr := errors.New("injected schedule directory sync failure")
		rollbackErr := errors.New("injected rollback directory sync failure")
		syncDir = func(d *os.File) error {
			if filepath.Clean(d.Name()) == filepath.Clean(m.dir) {
				if _, err := os.Lstat(filepath.Join(m.dir, "preferences.json")); err == nil {
					return saveErr
				}
				return rollbackErr
			}
			return d.Sync()
		}
		err := m.SetPreferences(Preferences{Enabled: true, Time: "04:00", MigrateToPackage: preferenceBool(false)})
		require.ErrorIs(t, err, saveErr, "SetPreferences")
		require.ErrorIs(t, err, rollbackErr, "SetPreferences")
		contents, exists, err := markerContents(t, m)
		require.NoError(t, err, "failed first save changed marker %q", contents)
		require.False(t, exists, "failed first save changed marker %q", contents)
		assertNotEnabled(t, m)
	})

	t.Run("prior_opt_out_marker_preserved", func(t *testing.T) {
		restoreSync(t)
		m := packageDefaultSplitFixtureManager(t)
		marker := filepath.Join(filepath.Dir(m.metadata), "raw-only")
		writeMarker(t, marker, "1\n")
		saveErr := errors.New("injected first schedule directory sync failure")
		syncDir = func(d *os.File) error {
			if filepath.Clean(d.Name()) == filepath.Clean(m.dir) {
				if _, err := os.Lstat(filepath.Join(m.dir, "preferences.json")); err == nil {
					return saveErr
				}
			}
			return d.Sync()
		}
		err := m.SetPreferences(Preferences{Enabled: true, Time: "04:00", MigrateToPackage: preferenceBool(false)})
		require.ErrorIs(t, err, saveErr, "SetPreferences")
		contents, exists, err := markerContents(t, m)
		require.NoError(t, err, "prior opt-out marker changed")
		require.True(t, exists, "prior opt-out marker changed")
		require.Equal(t, "1\n", contents, "prior opt-out marker changed")
		assertNotEnabled(t, m)
	})
}

func TestPackageDefaultMigrationPreferenceErrorStatus(t *testing.T) {
	m := packageDefaultSplitFixtureManager(t)
	status := m.Status()
	require.False(t, status.MigrationPreferenceError, "absent marker reported a migration preference error")
	encoded, err := json.Marshal(status)
	require.NoError(t, err)
	require.NotContains(t, string(encoded), "migration_preference_error", "absent marker serialized migration_preference_error")

	marker := filepath.Join(filepath.Dir(m.metadata), "raw-only")
	writeMarker(t, marker, "0\n")
	status = m.Status()
	require.True(t, status.MigrationPreferenceError, "invalid marker status = %+v", status)
	require.False(t, status.Available, "invalid marker status = %+v", status)
	encoded, err = json.Marshal(status)
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"migration_preference_error":true`, "invalid marker status omitted flag")
	require.NotContains(t, string(encoded), marker, "invalid marker status leaked details")
	require.NotContains(t, string(encoded), "marker content", "invalid marker status leaked details")

	// A pending package transaction remains the leading status while the safe flag stays visible.
	writeMarker(t, filepath.Join(filepath.Dir(m.metadata), "package-install-in-progress"), "")
	status = m.Status()
	require.True(t, status.PackageTransactionPending, "transaction + marker error status = %+v", status)
	require.True(t, status.MigrationPreferenceError, "transaction + marker error status = %+v", status)
	require.False(t, status.Available, "transaction + marker error status = %+v", status)
	encoded, err = json.Marshal(status)
	require.NoError(t, err)
	require.Contains(t, string(encoded), `"package_transaction_pending":true`, "transaction precedence lost a status flag")
	require.Contains(t, string(encoded), `"migration_preference_error":true`, "transaction precedence lost a status flag")

	require.NoError(t, os.Remove(marker))
	writeMarker(t, marker, "1\n")
	status = m.Status()
	require.False(t, status.MigrationPreferenceError, "valid marker did not clear error flag while transaction remains: %+v", status)
	require.True(t, status.PackageTransactionPending, "valid marker did not clear error flag while transaction remains: %+v", status)
}

func TestPackageDefaultRawOnlyFailureDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		name    string
		setup   func(t *testing.T, path string)
		cleanup func(t *testing.T, path string)
		cause   string
	}{
		{
			name: "symlink_to_valid_file",
			setup: func(t *testing.T, path string) {
				target := path + "-target"
				require.NoError(t, os.WriteFile(target, []byte("1\n"), 0600))
				require.NoError(t, os.Symlink(filepath.Base(target), path))
			},
			cleanup: func(t *testing.T, path string) {
				require.NoError(t, os.Remove(path))
				require.NoError(t, os.Remove(path+"-target"))
			},
			cause: "not a regular file",
		},
		{
			name: "directory",
			setup: func(t *testing.T, path string) {
				require.NoError(t, os.Mkdir(path, 0700))
			},
			cleanup: func(t *testing.T, path string) {
				require.NoError(t, os.Remove(path))
			},
			cause: "not a regular file",
		},
		{
			name:    "wrong_size",
			setup:   func(t *testing.T, path string) { writeMarker(t, path, "1") },
			cleanup: func(t *testing.T, path string) { removeMarkerFixture(t, path) },
			cause:   "marker size",
		},
		{
			name:    "wrong_content",
			setup:   func(t *testing.T, path string) { writeMarker(t, path, "0\n") },
			cleanup: func(t *testing.T, path string) { removeMarkerFixture(t, path) },
			cause:   "marker content",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := packageDefaultSplitFixtureManager(t)
			path := filepath.Join(filepath.Dir(m.metadata), "raw-only")
			var logs bytes.Buffer
			m.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			tc.setup(t, path)

			err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"})
			var markerErr *rawOnlyError
			require.ErrorIs(t, err, ErrUnavailable, "SetPreferences")
			require.ErrorAs(t, err, &markerErr, "SetPreferences")
			require.Equal(t, path, markerErr.path, "rawOnlyError path")
			require.ErrorContains(t, markerErr.cause, tc.cause, "rawOnlyError cause")
			message := err.Error()
			require.Contains(t, message, "raw-only", "distinct safe error message")
			require.Contains(t, message, "repair or remove", "distinct safe error message")
			require.NotContains(t, message, "managed installation", "distinct safe error message")
			require.NotContains(t, message, path, "distinct safe error message")

			// Repeated operations over one invalid marker log a single bounded warning.
			for range 2 {
				status := m.Status()
				require.False(t, status.Available, "status available with invalid marker: %+v", status)
				m.Check(context.Background(), true)
				require.ErrorIs(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}), ErrUnavailable, "repeated SetPreferences")
				require.ErrorIs(t, m.Start("v0.5.0", false), ErrUnavailable, "Start")
				require.False(t, m.scheduled(context.Background(), time.Now), "scheduler requested a retry with an invalid marker")
			}
			warnings := decodePackageDefaultLogWarnings(t, logs.Bytes())
			require.Len(t, warnings, 1, "warnings: %s", logs.String())
			require.Equal(t, path, fmt.Sprint(warnings[0]["path"]), "warning path")
			require.Contains(t, fmt.Sprint(warnings[0]["err"]), tc.cause, "warning cause")

			// Recovery resets the bounded warning for a later failure episode.
			tc.cleanup(t, path)
			status := m.Status()
			require.True(t, status.Available, "status did not recover after removing invalid marker: %+v", status)
			require.NotNil(t, status.Preferences.MigrateToPackage, "status did not recover after removing invalid marker: %+v", status)
			require.True(t, *status.Preferences.MigrateToPackage, "status did not recover after removing invalid marker: %+v", status)
			tc.setup(t, path)
			require.ErrorIs(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}), ErrUnavailable, "recurred SetPreferences")
			require.Len(t, decodePackageDefaultLogWarnings(t, logs.Bytes()), 2, "warnings after recovery: %s", logs.String())
		})
	}
}

func removeMarkerFixture(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.Remove(path))
}

func TestPackageDefaultRawOnlyReadFailureDiagnostics(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permission checks")
	}
	m := packageDefaultSplitFixtureManager(t)
	path := filepath.Join(filepath.Dir(m.metadata), "raw-only")
	writeMarker(t, path, "1\n")
	require.NoError(t, os.Chmod(path, 0000))
	t.Cleanup(func() { _ = os.Chmod(path, 0600) })
	var logs bytes.Buffer
	m.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))

	err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"})
	var markerErr *rawOnlyError
	require.ErrorIs(t, err, ErrUnavailable, "SetPreferences")
	require.ErrorAs(t, err, &markerErr, "SetPreferences")
	require.ErrorContains(t, markerErr.cause, "open marker", "read failure cause")
	for range 3 {
		status := m.Status()
		require.False(t, status.Available, "status available with unreadable marker: %+v", status)
	}
	warnings := decodePackageDefaultLogWarnings(t, logs.Bytes())
	require.Len(t, warnings, 1, "warnings: %s", logs.String())
	require.Contains(t, fmt.Sprint(warnings[0]["err"]), "open marker", "warning cause")
	require.Equal(t, path, fmt.Sprint(warnings[0]["path"]), "warning path")

	require.NoError(t, os.Chmod(path, 0600))
	status := m.Status()
	require.True(t, status.Available, "status did not recover after restoring marker permissions: %+v", status)
	require.NotNil(t, status.Preferences.MigrateToPackage, "status did not recover after restoring marker permissions: %+v", status)
	require.False(t, *status.Preferences.MigrateToPackage, "status did not recover after restoring marker permissions: %+v", status)
	require.NoError(t, os.Chmod(path, 0000))
	require.ErrorIs(t, m.Start("v0.5.0", false), ErrUnavailable, "recurred Start")
	require.Len(t, decodePackageDefaultLogWarnings(t, logs.Bytes()), 2, "warnings after recovery: %s", logs.String())
}

func TestPackageDefaultMarkerCleanupFailurePreserved(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	m := packageDefaultSplitFixtureManager(t)
	share := filepath.Dir(m.metadata)
	marker := filepath.Join(share, "raw-only")
	originalSync := syncDir
	t.Cleanup(func() {
		syncDir = originalSync
		_ = os.Chmod(share, 0700)
	})
	syncErr := errors.New("injected marker directory sync failure")
	syncDir = func(d *os.File) error {
		if filepath.Clean(d.Name()) != filepath.Clean(share) {
			return d.Sync()
		}
		if err := os.Chmod(share, 0500); err != nil {
			return fmt.Errorf("chmod marker directory fixture: %w", err)
		}
		return syncErr
	}
	err := m.SetPreferences(Preferences{Enabled: true, Time: "05:00", MigrateToPackage: preferenceBool(false)})
	require.ErrorIs(t, err, syncErr, "SetPreferences")
	var pathErr *os.PathError
	require.ErrorAs(t, err, &pathErr, "cleanup error was discarded")
	require.Equal(t, marker, pathErr.Path, "cleanup error was discarded")
	contents, exists, readErr := markerContents(t, m)
	require.NoError(t, readErr, "marker after failed cleanup")
	require.True(t, exists, "marker after failed cleanup")
	require.Equal(t, "1\n", contents, "marker after failed cleanup")
	_, statErr := os.Stat(filepath.Join(m.dir, "preferences.json"))
	require.ErrorIs(t, statErr, os.ErrNotExist, "preferences after failed opt-out")
	got := m.Status().Preferences
	require.False(t, got.Enabled, "failed opt-out changed visible schedule: %+v", got)
	require.Equal(t, defaultTime, got.Time, "failed opt-out changed visible schedule: %+v", got)
}

func TestPackageDefaultRawOnlyInvalidMarker(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"symlink", func(t *testing.T, path string) {
			target := filepath.Join(filepath.Dir(path), "raw-only-target")
			require.NoError(t, os.WriteFile(target, []byte("1\n"), 0600))
			require.NoError(t, os.Symlink("raw-only-target", path))
		}},
		{"directory", func(t *testing.T, path string) {
			require.NoError(t, os.Mkdir(path, 0700))
		}},
		{"empty", func(t *testing.T, path string) { writeMarker(t, path, "") }},
		{"missing_newline", func(t *testing.T, path string) { writeMarker(t, path, "1") }},
		{"wrong_value", func(t *testing.T, path string) { writeMarker(t, path, "0\n") }},
		{"extra_newline", func(t *testing.T, path string) { writeMarker(t, path, "1\n\n") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := packageDefaultSplitFixtureManager(t)
			path := filepath.Join(filepath.Dir(m.metadata), "raw-only")
			tc.setup(t, path)
			got := m.Status()
			require.False(t, got.Available, "invalid marker did not fail closed: %+v", got)
			require.Nil(t, got.Preferences.MigrateToPackage, "invalid marker did not fail closed: %+v", got)
			require.ErrorIs(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}), ErrUnavailable, "preferences accepted invalid marker")
			require.ErrorIs(t, m.Start("v0.5.0", false), ErrUnavailable, "Start accepted invalid marker")
			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrUnavailable, "migration accepted invalid marker")
			require.False(t, m.scheduled(context.Background(), time.Now), "scheduler requested retry with invalid marker")
			m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
				require.FailNow(t, "invalid marker did not suppress an explicit release check")
				return nil, nil
			})}
			m.Check(context.Background(), true)
			require.True(t, m.checked.IsZero(), "check updated cache with invalid marker: %v", m.checked)
		})
	}
}

func writeMarker(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0600))
}

func TestPackageDefaultMarkerWriteRollback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	m := packageDefaultSplitFixtureManager(t)
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:00"}))
	prefsPath := filepath.Join(m.dir, "preferences.json")
	before, err := os.ReadFile(prefsPath)
	require.NoError(t, err)
	share := filepath.Dir(m.metadata)
	require.NoError(t, os.Chmod(share, 0500))
	t.Cleanup(func() { _ = os.Chmod(share, 0700) })
	err = m.SetPreferences(Preferences{Enabled: true, Time: "05:00", MigrateToPackage: preferenceBool(false)})
	require.Error(t, err, "opt-out succeeded despite unwritable marker directory")
	after, readErr := os.ReadFile(prefsPath)
	require.NoError(t, readErr, "preferences not rolled back after marker failure")
	require.Equal(t, before, after, "preferences not rolled back after marker failure")
	got := m.Status().Preferences
	require.True(t, got.Enabled, "status changed after marker failure: %+v", got)
	require.Equal(t, "04:00", got.Time, "status changed after marker failure: %+v", got)
	require.NotNil(t, got.MigrateToPackage, "status changed after marker failure: %+v", got)
	require.True(t, *got.MigrateToPackage, "status changed after marker failure: %+v", got)
	_, exists, err := markerContents(t, m)
	require.NoError(t, err, "marker changed after failed create")
	require.False(t, exists, "marker changed after failed create")
}

func TestPackageDefaultMarkerSyncFailureRollback(t *testing.T) {
	restoreHooks := func(t *testing.T) {
		t.Helper()
		fileSync, dirSync := syncFile, syncDir
		t.Cleanup(func() {
			syncFile, syncDir = fileSync, dirSync
		})
	}
	for _, tc := range []struct {
		name         string
		initialOpt   bool
		newMigration bool
	}{
		{"opt_out_create", false, false},
		{"opt_out_remove", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			restoreHooks(t)
			m := packageDefaultSplitFixtureManager(t)
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:00", MigrateToPackage: preferenceBool(!tc.initialOpt)}))
			before, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
			require.NoError(t, err)
			beforeMarker, beforeExists, err := markerContents(t, m)
			require.NoError(t, err, "initial marker")
			require.Equal(t, tc.initialOpt, beforeExists, "initial marker")
			if beforeExists {
				require.Equal(t, "1\n", beforeMarker, "initial marker")
			}
			share := filepath.Dir(m.metadata)
			syncErr := errors.New("injected marker dir sync failure")
			syncDir = func(d *os.File) error {
				if filepath.Clean(d.Name()) == filepath.Clean(share) {
					return syncErr
				}
				return d.Sync()
			}
			err = m.SetPreferences(Preferences{Enabled: true, Time: "05:00", MigrateToPackage: preferenceBool(tc.newMigration)})
			require.ErrorIs(t, err, syncErr, "SetPreferences")
			after, readErr := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
			require.NoError(t, readErr, "preferences changed after marker sync failure")
			require.Equal(t, before, after, "preferences changed after marker sync failure")
			afterMarker, afterExists, err := markerContents(t, m)
			require.NoError(t, err, "marker changed after sync failure")
			require.Equal(t, tc.initialOpt, afterExists, "marker changed after sync failure")
			require.Equal(t, beforeMarker, afterMarker, "marker changed after sync failure")
			got := m.Status().Preferences
			require.True(t, got.Enabled, "status changed after sync failure: %+v", got)
			require.Equal(t, "04:00", got.Time, "status changed after sync failure: %+v", got)
			require.NotNil(t, got.MigrateToPackage, "status changed after sync failure: %+v", got)
			require.Equal(t, !tc.initialOpt, *got.MigrateToPackage, "status changed after sync failure: %+v", got)
		})
	}
}

func TestPackageDefaultPreferenceJSONIgnored(t *testing.T) {
	m := packageDefaultSplitFixtureManager(t)
	prefsPath := filepath.Join(m.dir, "preferences.json")
	require.NoError(t, os.WriteFile(prefsPath, []byte(`{"enabled":false,"time":"04:00","migrate_to_package":false}`), 0600))
	got := m.Status().Preferences
	require.NotNil(t, got.MigrateToPackage, "preferences JSON overrode absent marker: %+v", got)
	require.True(t, *got.MigrateToPackage, "preferences JSON overrode absent marker: %+v", got)
	_, exists, err := markerContents(t, m)
	require.NoError(t, err, "status created marker from preferences JSON")
	require.False(t, exists, "status created marker from preferences JSON")
	require.NoError(t, m.SetPreferences(Preferences{Enabled: false, Time: "04:00"}))
	saved, err := os.ReadFile(prefsPath)
	require.NoError(t, err, "schedule save retained duplicate migration JSON")
	require.NotContains(t, string(saved), "migrate_to_package", "schedule save retained duplicate migration JSON")
}

func TestPackageDefaultMigrationChoiceSelection(t *testing.T) {
	now := time.Date(2026, 11, 7, 4, 30, 0, 0, time.Local)
	releaseBody := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "S99keenproxy", "install.sh", "SHA256SUMS")

	t.Run("default_migration_requires_package_assets_without_raw_fallback", func(t *testing.T) {
		m := fixtureManager(t)
		m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(releaseBody))}, nil
		})}
		m.Check(context.Background(), true)
		m.start = func(installState, releaseIdentity) error {
			require.FailNow(t, "default update fell back to raw launch")
			return nil
		}
		require.ErrorIs(t, m.Start("v0.5.0", false), ErrMigrationUnavailable, "default update without package assets")
		_, exists, err := markerContents(t, m)
		require.NoError(t, err, "failed update changed marker")
		require.False(t, exists, "failed update changed marker")
		// Make the scheduled attempt due so it would launch if raw fallback were allowed.
		require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: now.Format("15:04")}))
		require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "scheduled update requested busy retry without launching")
		got := m.Status()
		require.Equal(t, "v0.5.0", got.Latest, "scheduled due check did not prove ineligible target: %+v", got)
		require.False(t, got.PackageMigrationAvailable, "scheduled due check did not prove ineligible target: %+v", got)
		saved, err := m.settings()
		require.NoError(t, err, "due scheduled attempt was not recorded")
		require.Equal(t, now.Format(time.DateOnly), saved.AttemptDate, "due scheduled attempt was not recorded: %+v", saved)
		_, exists, err = markerContents(t, m)
		require.NoError(t, err, "scheduled update changed marker")
		require.False(t, exists, "scheduled update changed marker")
	})

	t.Run("opt_out_persists_through_manual_and_scheduled_raw", func(t *testing.T) {
		m := fixtureManager(t)
		require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(false)}))
		m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(releaseBody))}, nil
		})}
		m.Check(context.Background(), true)
		starts := 0
		m.start = func(current installState, target releaseIdentity) error {
			starts++
			require.Equal(t, "v0.4.0", current.Current, "unexpected raw launch: %+v %+v", current, target)
			require.Equal(t, releaseIdentity{tag: "v0.5.0", variant: "full"}, target, "unexpected raw launch: %+v %+v", current, target)
			return nil
		}
		require.NoError(t, m.Start("v0.5.0", false))
		m.scheduled(context.Background(), func() time.Time { return now })
		require.Equal(t, 2, starts, "want manual and scheduled raw launches")
		contents, exists, err := markerContents(t, m)
		require.NoError(t, err, "raw update changed opt-out marker")
		require.True(t, exists, "raw update changed opt-out marker")
		require.Equal(t, "1\n", contents, "raw update changed opt-out marker")
	})

	t.Run("explicit_override_for_action_does_not_persist_marker", func(t *testing.T) {
		m := fixtureManager(t)
		m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(releaseBody))}, nil
		})}
		m.Check(context.Background(), true)
		starts := 0
		m.start = func(installState, releaseIdentity) error {
			starts++
			return nil
		}
		require.NoError(t, m.Install("v0.5.0", false, preferenceBool(false)), "explicit raw override failed")
		require.Equal(t, 1, starts, "explicit raw override starts")
		_, exists, err := markerContents(t, m)
		require.NoError(t, err, "explicit raw override persisted marker")
		require.False(t, exists, "explicit raw override persisted marker")
		require.ErrorIs(t, m.Install("v0.5.0", false, preferenceBool(true)), ErrMigrationUnavailable, "explicit migration without assets")
		_, exists, err = markerContents(t, m)
		require.NoError(t, err, "explicit migration changed preference")
		require.False(t, exists, "explicit migration changed preference")
	})

	t.Run("rollback_never_migrates_or_changes_preference", func(t *testing.T) {
		for _, optOut := range []bool{false, true} {
			m := fixtureManager(t)
			if optOut {
				writeRawOptOutFixture(t, m)
			}
			starts := 0
			m.start = func(current installState, target releaseIdentity) error {
				starts++
				require.Equal(t, releaseIdentity{tag: "v0.3.0", variant: "full"}, target, "unexpected rollback target")
				return nil
			}
			require.NoError(t, m.Start("v0.3.0", true), "rollback optOut=%t", optOut)
			require.ErrorIs(t, m.Install("v0.3.0", true, preferenceBool(true)), ErrMigrationUnavailable, "rollback with migration")
			contents, exists, err := markerContents(t, m)
			require.NoError(t, err, "rollback changed marker optOut=%t", optOut)
			require.Equal(t, optOut, exists, "rollback changed marker optOut=%t", optOut)
			if exists {
				require.Equal(t, "1\n", contents, "rollback changed marker optOut=%t", optOut)
			}
			require.Equal(t, 1, starts, "rollback starts")
		}
	})
}
