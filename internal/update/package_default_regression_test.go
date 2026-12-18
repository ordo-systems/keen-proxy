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
)

func packageDefaultSplitFixtureManager(t *testing.T) *Manager {
	t.Helper()
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	if err := os.MkdirAll(share, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(share, "release")
	if err := os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600); err != nil {
		t.Fatal(err)
	}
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
	if got := m.Status().Preferences; got.MigrateToPackage == nil || !*got.MigrateToPackage {
		t.Fatalf("historical absent marker did not enable migration preference: %+v", got)
	}
	if _, exists, err := markerContents(t, m); err != nil || exists {
		t.Fatalf("status created raw-only marker: exists=%t err=%v", exists, err)
	}

	// A schedule save with no migration field preserves the absent marker.
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := markerContents(t, m); err != nil || exists {
		t.Fatalf("schedule save changed marker: exists=%t err=%v", exists, err)
	}
	if saved, err := os.ReadFile(filepath.Join(m.dir, "preferences.json")); err != nil ||
		strings.Contains(string(saved), "migrate_to_package") {
		t.Fatalf("preferences file duplicated migration state: %q, %v", saved, err)
	}

	// Explicit opt-out creates the marker beside the release record, not next to preferences.
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(false)}); err != nil {
		t.Fatal(err)
	}
	if contents, exists, err := markerContents(t, m); err != nil || !exists || contents != "1\n" {
		t.Fatalf("opt-out marker = %q exists=%t err=%v", contents, exists, err)
	}
	if _, err := os.Stat(filepath.Join(m.dir, "raw-only")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker was placed beside preferences: %v", err)
	}
	if saved, err := os.ReadFile(filepath.Join(m.dir, "preferences.json")); err != nil ||
		strings.Contains(string(saved), "migrate_to_package") {
		t.Fatalf("opt-out duplicated migration state in preferences: %q, %v", saved, err)
	}
	if got := m.Status().Preferences; got.MigrateToPackage == nil || *got.MigrateToPackage || !got.Enabled || got.Time != "04:30" {
		t.Fatalf("status did not expose saved opt-out: %+v", got)
	}

	restarted := &Manager{metadata: m.metadata, dir: m.dir, arch: "arm64"}
	if got := restarted.Status().Preferences; got.MigrateToPackage == nil || *got.MigrateToPackage {
		t.Fatalf("opt-out did not survive restart: %+v", got)
	}
	if err := restarted.SetPreferences(Preferences{Enabled: true, Time: "05:00"}); err != nil {
		t.Fatal(err)
	}
	if contents, exists, err := markerContents(t, restarted); err != nil || !exists || contents != "1\n" {
		t.Fatalf("schedule save did not preserve opt-out: %q exists=%t err=%v", contents, exists, err)
	}
	if got := restarted.Status().Preferences; got.MigrateToPackage == nil || *got.MigrateToPackage || got.Time != "05:00" {
		t.Fatalf("schedule save changed opt-out: %+v", got)
	}

	// Re-enabling removes the marker and persists across another restart.
	if err := restarted.SetPreferences(Preferences{Enabled: true, Time: "05:00", MigrateToPackage: preferenceBool(true)}); err != nil {
		t.Fatal(err)
	}
	if _, exists, err := markerContents(t, restarted); err != nil || exists {
		t.Fatalf("re-enable left marker: exists=%t err=%v", exists, err)
	}
	reenabled := &Manager{metadata: m.metadata, dir: m.dir, arch: "arm64"}
	if got := reenabled.Status().Preferences; got.MigrateToPackage == nil || !*got.MigrateToPackage {
		t.Fatalf("re-enabled preference did not survive restart: %+v", got)
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("marker path still exists: %v", err)
	}
}

func decodePackageDefaultLogWarnings(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var warnings []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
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
	if err := m.SetPreferences(pairs[1]); err != nil {
		t.Fatal(err)
	}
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
			t.Fatal(msg)
		}
	}
	restarted := &Manager{metadata: m.metadata, dir: m.dir, arch: m.arch, log: m.log}
	got := restarted.Status()
	if got.MigrationPreferenceError || !got.Available || !samePreferenceValues(got.Preferences, pairs[0]) {
		t.Fatalf("restarted final status = %+v, want %+v", got, pairs[0])
	}
	raw, exists, err := readMarker()
	if err != nil || !exists || raw != "1\n" {
		t.Fatalf("restarted marker = %q exists=%t err=%v, want 1\\n", raw, exists, err)
	}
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
		if _, err := os.Stat(prefsPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("failed first schedule save left %s visible: %v", prefsPath, err)
		}
		status := m.Status()
		if status.Preferences.Enabled || status.Preferences.Time != defaultTime {
			t.Fatalf("failed first schedule save left schedule enabled: %+v", status.Preferences)
		}
		calls := 0
		m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return nil, errors.New("unexpected release check after failed schedule save")
		})}
		now := time.Date(2026, 11, 7, 4, 0, 0, 0, time.Local)
		if m.scheduled(context.Background(), func() time.Time { return now }) {
			t.Fatal("scheduler requested a retry after failed first schedule save")
		}
		if calls != 0 {
			t.Fatalf("scheduler checked releases after failed first schedule save: %d calls", calls)
		}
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
		if !errors.Is(err, saveErr) {
			t.Fatalf("SetPreferences = %v, want %v", err, saveErr)
		}
		if contents, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("failed first save created marker %q exists=%t err=%v", contents, exists, err)
		}
		if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("marker path exists after failed first save: %v", err)
		}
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
		if !errors.Is(err, saveErr) || !errors.Is(err, rollbackErr) {
			t.Fatalf("SetPreferences = %v, want original %v and rollback %v", err, saveErr, rollbackErr)
		}
		if contents, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("failed first save changed marker %q exists=%t err=%v", contents, exists, err)
		}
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
		if !errors.Is(err, saveErr) {
			t.Fatalf("SetPreferences = %v, want %v", err, saveErr)
		}
		if contents, exists, err := markerContents(t, m); err != nil || !exists || contents != "1\n" {
			t.Fatalf("prior opt-out marker changed: %q exists=%t err=%v", contents, exists, err)
		}
		assertNotEnabled(t, m)
	})
}

func TestPackageDefaultMigrationPreferenceErrorStatus(t *testing.T) {
	m := packageDefaultSplitFixtureManager(t)
	status := m.Status()
	if status.MigrationPreferenceError {
		t.Fatal("absent marker reported a migration preference error")
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "migration_preference_error") {
		t.Fatalf("absent marker serialized migration_preference_error: %s", encoded)
	}

	marker := filepath.Join(filepath.Dir(m.metadata), "raw-only")
	writeMarker(t, marker, "0\n")
	status = m.Status()
	if !status.MigrationPreferenceError || status.Available {
		t.Fatalf("invalid marker status = %+v", status)
	}
	encoded, err = json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"migration_preference_error":true`)) ||
		bytes.Contains(encoded, []byte(marker)) || bytes.Contains(encoded, []byte("marker content")) {
		t.Fatalf("invalid marker status leaked details or omitted flag: %s", encoded)
	}

	// A pending package transaction remains the leading status while the safe flag stays visible.
	writeMarker(t, filepath.Join(filepath.Dir(m.metadata), "package-install-in-progress"), "")
	status = m.Status()
	if !status.PackageTransactionPending || !status.MigrationPreferenceError || status.Available {
		t.Fatalf("transaction + marker error status = %+v", status)
	}
	encoded, err = json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(encoded, []byte(`"package_transaction_pending":true`)) ||
		!bytes.Contains(encoded, []byte(`"migration_preference_error":true`)) {
		t.Fatalf("transaction precedence lost a status flag: %s", encoded)
	}

	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	writeMarker(t, marker, "1\n")
	status = m.Status()
	if status.MigrationPreferenceError || !status.PackageTransactionPending {
		t.Fatalf("valid marker did not clear error flag while transaction remains: %+v", status)
	}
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
				if err := os.WriteFile(target, []byte("1\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Base(target), path); err != nil {
					t.Fatal(err)
				}
			},
			cleanup: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path + "-target"); err != nil {
					t.Fatal(err)
				}
			},
			cause: "not a regular file",
		},
		{
			name: "directory",
			setup: func(t *testing.T, path string) {
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			},
			cleanup: func(t *testing.T, path string) {
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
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
			if !errors.Is(err, ErrUnavailable) || !errors.As(err, &markerErr) {
				t.Fatalf("SetPreferences = %v, want rawOnlyError wrapping ErrUnavailable", err)
			}
			if markerErr.path != path || markerErr.cause == nil || !strings.Contains(markerErr.cause.Error(), tc.cause) {
				t.Fatalf("rawOnlyError path=%q cause=%v, want cause containing %q", markerErr.path, markerErr.cause, tc.cause)
			}
			message := err.Error()
			if !strings.Contains(message, "raw-only") || !strings.Contains(message, "repair or remove") ||
				strings.Contains(message, "managed installation") || strings.Contains(message, path) {
				t.Fatalf("distinct safe error message = %q", message)
			}

			// Repeated operations over one invalid marker log a single bounded warning.
			for range 2 {
				if status := m.Status(); status.Available {
					t.Fatalf("status available with invalid marker: %+v", status)
				}
				m.Check(context.Background(), true)
				if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("repeated SetPreferences = %v", err)
				}
				if err := m.Start("v0.5.0", false); !errors.Is(err, ErrUnavailable) {
					t.Fatalf("Start = %v", err)
				}
				if m.scheduled(context.Background(), time.Now) {
					t.Fatal("scheduler requested a retry with an invalid marker")
				}
			}
			warnings := decodePackageDefaultLogWarnings(t, logs.Bytes())
			if len(warnings) != 1 {
				t.Fatalf("warnings = %d, want 1: %s", len(warnings), logs.String())
			}
			if got := fmt.Sprint(warnings[0]["path"]); got != path {
				t.Fatalf("warning path = %q, want %q", got, path)
			}
			if got := fmt.Sprint(warnings[0]["err"]); !strings.Contains(got, tc.cause) {
				t.Fatalf("warning cause = %q, want %q", got, tc.cause)
			}

			// Recovery resets the bounded warning for a later failure episode.
			tc.cleanup(t, path)
			status := m.Status()
			if !status.Available || status.Preferences.MigrateToPackage == nil || !*status.Preferences.MigrateToPackage {
				t.Fatalf("status did not recover after removing invalid marker: %+v", status)
			}
			tc.setup(t, path)
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("recurred SetPreferences = %v", err)
			}
			if got := len(decodePackageDefaultLogWarnings(t, logs.Bytes())); got != 2 {
				t.Fatalf("warnings after recovery = %d, want 2: %s", got, logs.String())
			}
		})
	}
}

func removeMarkerFixture(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
}

func TestPackageDefaultRawOnlyReadFailureDiagnostics(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permission checks")
	}
	m := packageDefaultSplitFixtureManager(t)
	path := filepath.Join(filepath.Dir(m.metadata), "raw-only")
	writeMarker(t, path, "1\n")
	if err := os.Chmod(path, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0600) })
	var logs bytes.Buffer
	m.log = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))

	err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"})
	var markerErr *rawOnlyError
	if !errors.Is(err, ErrUnavailable) || !errors.As(err, &markerErr) {
		t.Fatalf("SetPreferences = %v, want rawOnlyError wrapping ErrUnavailable", err)
	}
	if markerErr.cause == nil || !strings.Contains(markerErr.cause.Error(), "open marker") {
		t.Fatalf("read failure cause = %v, want open marker error", markerErr.cause)
	}
	for range 3 {
		if status := m.Status(); status.Available {
			t.Fatalf("status available with unreadable marker: %+v", status)
		}
	}
	warnings := decodePackageDefaultLogWarnings(t, logs.Bytes())
	if len(warnings) != 1 {
		t.Fatalf("warnings = %d, want 1: %s", len(warnings), logs.String())
	}
	if got := fmt.Sprint(warnings[0]["err"]); !strings.Contains(got, "open marker") {
		t.Fatalf("warning cause = %q, want open marker", got)
	}
	if got := fmt.Sprint(warnings[0]["path"]); got != path {
		t.Fatalf("warning path = %q, want %q", got, path)
	}

	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if status := m.Status(); !status.Available || status.Preferences.MigrateToPackage == nil || *status.Preferences.MigrateToPackage {
		t.Fatalf("status did not recover after restoring marker permissions: %+v", status)
	}
	if err := os.Chmod(path, 0000); err != nil {
		t.Fatal(err)
	}
	if err := m.Start("v0.5.0", false); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("recurred Start = %v", err)
	}
	if got := len(decodePackageDefaultLogWarnings(t, logs.Bytes())); got != 2 {
		t.Fatalf("warnings after recovery = %d, want 2: %s", got, logs.String())
	}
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
	if !errors.Is(err, syncErr) {
		t.Fatalf("SetPreferences = %v, want %v", err, syncErr)
	}
	var pathErr *os.PathError
	if !errors.As(err, &pathErr) || pathErr.Path != marker {
		t.Fatalf("cleanup error was discarded: %v", err)
	}
	if contents, exists, readErr := markerContents(t, m); readErr != nil || !exists || contents != "1\n" {
		t.Fatalf("marker after failed cleanup = %q exists=%t err=%v", contents, exists, readErr)
	}
	if _, statErr := os.Stat(filepath.Join(m.dir, "preferences.json")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("preferences after failed opt-out = %v, want prior absent visibility", statErr)
	}
	if got := m.Status().Preferences; got.Enabled || got.Time != defaultTime {
		t.Fatalf("failed opt-out changed visible schedule: %+v", got)
	}
}

func TestPackageDefaultRawOnlyInvalidMarker(t *testing.T) {
	tests := []struct {
		name  string
		setup func(t *testing.T, path string)
	}{
		{"symlink", func(t *testing.T, path string) {
			target := filepath.Join(filepath.Dir(path), "raw-only-target")
			if err := os.WriteFile(target, []byte("1\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("raw-only-target", path); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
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
			if got := m.Status(); got.Available || got.Preferences.MigrateToPackage != nil {
				t.Fatalf("invalid marker did not fail closed: %+v", got)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("preferences accepted invalid marker: %v", err)
			}
			if err := m.Start("v0.5.0", false); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("Start accepted invalid marker: %v", err)
			}
			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("migration accepted invalid marker: %v", err)
			}
			if m.scheduled(context.Background(), time.Now) {
				t.Fatal("scheduler requested retry with invalid marker")
			}
			m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("invalid marker did not suppress an explicit release check")
				return nil, nil
			})}
			m.Check(context.Background(), true)
			if mc := m.checked; !mc.IsZero() {
				t.Fatalf("check updated cache with invalid marker: %v", mc)
			}
		})
	}
}

func writeMarker(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPackageDefaultMarkerWriteRollback(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permission checks")
	}
	m := packageDefaultSplitFixtureManager(t)
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:00"}); err != nil {
		t.Fatal(err)
	}
	prefsPath := filepath.Join(m.dir, "preferences.json")
	before, err := os.ReadFile(prefsPath)
	if err != nil {
		t.Fatal(err)
	}
	share := filepath.Dir(m.metadata)
	if err := os.Chmod(share, 0500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(share, 0700) })
	err = m.SetPreferences(Preferences{Enabled: true, Time: "05:00", MigrateToPackage: preferenceBool(false)})
	if err == nil {
		t.Fatal("opt-out succeeded despite unwritable marker directory")
	}
	after, readErr := os.ReadFile(prefsPath)
	if readErr != nil || !bytes.Equal(after, before) {
		t.Fatalf("preferences not rolled back after marker failure: before=%q after=%q err=%v", before, after, readErr)
	}
	if got := m.Status().Preferences; !got.Enabled || got.Time != "04:00" || got.MigrateToPackage == nil || !*got.MigrateToPackage {
		t.Fatalf("status changed after marker failure: %+v", got)
	}
	if _, exists, err := markerContents(t, m); err != nil || exists {
		t.Fatalf("marker changed after failed create: exists=%t err=%v", exists, err)
	}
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
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:00", MigrateToPackage: preferenceBool(!tc.initialOpt)}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
			if err != nil {
				t.Fatal(err)
			}
			beforeMarker, beforeExists, err := markerContents(t, m)
			if err != nil || beforeExists != tc.initialOpt || (beforeExists && beforeMarker != "1\n") {
				t.Fatalf("initial marker = %q %t %v", beforeMarker, beforeExists, err)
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
			if !errors.Is(err, syncErr) {
				t.Fatalf("SetPreferences err = %v, want %v", err, syncErr)
			}
			after, readErr := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
			if readErr != nil || !bytes.Equal(after, before) {
				t.Fatalf("preferences changed after marker sync failure: before=%q after=%q err=%v", before, after, readErr)
			}
			afterMarker, afterExists, err := markerContents(t, m)
			if err != nil || afterExists != tc.initialOpt || afterMarker != beforeMarker {
				t.Fatalf("marker changed after sync failure: %q %t %v", afterMarker, afterExists, err)
			}
			if got := m.Status().Preferences; !got.Enabled || got.Time != "04:00" ||
				got.MigrateToPackage == nil || *got.MigrateToPackage != !tc.initialOpt {
				t.Fatalf("status changed after sync failure: %+v", got)
			}
		})
	}
}

func TestPackageDefaultPreferenceJSONIgnored(t *testing.T) {
	m := packageDefaultSplitFixtureManager(t)
	prefsPath := filepath.Join(m.dir, "preferences.json")
	if err := os.WriteFile(prefsPath, []byte(`{"enabled":false,"time":"04:00","migrate_to_package":false}`), 0600); err != nil {
		t.Fatal(err)
	}
	if got := m.Status().Preferences; got.MigrateToPackage == nil || !*got.MigrateToPackage {
		t.Fatalf("preferences JSON overrode absent marker: %+v", got)
	}
	if _, exists, err := markerContents(t, m); err != nil || exists {
		t.Fatalf("status created marker from preferences JSON: %t %v", exists, err)
	}
	if err := m.SetPreferences(Preferences{Enabled: false, Time: "04:00"}); err != nil {
		t.Fatal(err)
	}
	saved, err := os.ReadFile(prefsPath)
	if err != nil || strings.Contains(string(saved), "migrate_to_package") {
		t.Fatalf("schedule save retained duplicate migration JSON: %q, %v", saved, err)
	}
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
			t.Fatal("default update fell back to raw launch")
			return nil
		}
		if err := m.Start("v0.5.0", false); !errors.Is(err, ErrMigrationUnavailable) {
			t.Fatalf("default update without package assets = %v", err)
		}
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("failed update changed marker: %t %v", exists, err)
		}
		// Make the scheduled attempt due so it would launch if raw fallback were allowed.
		if err := m.SetPreferences(Preferences{Enabled: true, Time: now.Format("15:04")}); err != nil {
			t.Fatal(err)
		}
		if m.scheduled(context.Background(), func() time.Time { return now }) {
			t.Fatal("scheduled update requested busy retry without launching")
		}
		if got := m.Status(); got.Latest != "v0.5.0" || got.PackageMigrationAvailable {
			t.Fatalf("scheduled due check did not prove ineligible target: %+v", got)
		}
		if saved, err := m.settings(); err != nil || saved.AttemptDate != now.Format(time.DateOnly) {
			t.Fatalf("due scheduled attempt was not recorded: %+v, %v", saved, err)
		}
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("scheduled update changed marker: %t %v", exists, err)
		}
	})

	t.Run("opt_out_persists_through_manual_and_scheduled_raw", func(t *testing.T) {
		m := fixtureManager(t)
		if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(false)}); err != nil {
			t.Fatal(err)
		}
		m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(releaseBody))}, nil
		})}
		m.Check(context.Background(), true)
		starts := 0
		m.start = func(current installState, target releaseIdentity) error {
			starts++
			if current.Current != "v0.4.0" || target != (releaseIdentity{tag: "v0.5.0", variant: "full"}) {
				t.Fatalf("unexpected raw launch: %+v %+v", current, target)
			}
			return nil
		}
		if err := m.Start("v0.5.0", false); err != nil {
			t.Fatal(err)
		}
		m.scheduled(context.Background(), func() time.Time { return now })
		if starts != 2 {
			t.Fatalf("raw launches = %d, want manual and scheduled", starts)
		}
		if contents, exists, err := markerContents(t, m); err != nil || !exists || contents != "1\n" {
			t.Fatalf("raw update changed opt-out marker: %q %t %v", contents, exists, err)
		}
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
		if err := m.Install("v0.5.0", false, preferenceBool(false)); err != nil {
			t.Fatalf("explicit raw override failed: %v", err)
		}
		if starts != 1 {
			t.Fatalf("explicit raw override starts = %d", starts)
		}
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("explicit raw override persisted marker: %t %v", exists, err)
		}
		if err := m.Install("v0.5.0", false, preferenceBool(true)); !errors.Is(err, ErrMigrationUnavailable) {
			t.Fatalf("explicit migration without assets = %v", err)
		}
		if _, exists, err := markerContents(t, m); err != nil || exists {
			t.Fatalf("explicit migration changed preference: %t %v", exists, err)
		}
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
				if target != (releaseIdentity{tag: "v0.3.0", variant: "full"}) {
					t.Fatalf("unexpected rollback target: %+v", target)
				}
				return nil
			}
			if err := m.Start("v0.3.0", true); err != nil {
				t.Fatalf("rollback optOut=%t: %v", optOut, err)
			}
			if err := m.Install("v0.3.0", true, preferenceBool(true)); !errors.Is(err, ErrMigrationUnavailable) {
				t.Fatalf("rollback with migration = %v", err)
			}
			contents, exists, err := markerContents(t, m)
			if err != nil || exists != optOut || (exists && contents != "1\n") {
				t.Fatalf("rollback changed marker optOut=%t: %q %t %v", optOut, contents, exists, err)
			}
			if starts != 1 {
				t.Fatalf("rollback starts = %d", starts)
			}
		}
	})
}
