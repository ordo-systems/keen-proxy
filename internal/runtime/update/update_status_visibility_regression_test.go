package update

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"
)

func TestUpdateStatusVisibilityRegression(t *testing.T) {
	checked := time.Date(2026, 12, 1, 3, 5, 0, 0, time.UTC)
	fallback := Preferences{Time: "04:00"}
	var job *Job
	if runtime.GOOS == "linux" {
		job = &Job{State: "success", Target: "v2.4.0"}
	}
	available := Status{
		Available: true, Current: "v2.5.0", Previous: "v2.4.0",
		Preferences: Preferences{Enabled: true, Time: "06:20", MigrateToPackage: preferenceBool(true)}, Job: job,
	}
	ready := available
	ready.Latest, ready.CheckedAt = "v2.6.0", &checked

	t.Run("nil_manager_returns_defaults", func(t *testing.T) {
		var m *Manager
		assertStatusVisibility(t, m.Status(), Status{Preferences: fallback})
	})
	t.Run("missing_metadata_hides_job_and_cache", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		if err := os.Remove(m.metadata); err != nil {
			t.Fatal(err)
		}
		assertStatusVisibility(t, m.Status(), Status{Preferences: fallback})
	})
	t.Run("package_owner_offers_package_updates_without_rollback", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		writeStatusVisibilityFile(t, m, "package-owner", "keenproxy\n")
		assertStatusVisibility(t, m.Status(), Status{
			Available: true, PackageManaged: true, Current: "v2.5.0",
			CheckedAt: &checked, Preferences: Preferences{Enabled: true, Time: "06:20"}, Job: job,
		})
	})
	t.Run("pending_transaction_without_metadata_keeps_job", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		if err := os.Remove(m.metadata); err != nil {
			t.Fatal(err)
		}
		writeStatusVisibilityFile(t, m, "migration-in-progress", "synthetic pending marker\n")
		assertStatusVisibility(t, m.Status(), Status{
			PackageTransactionPending: true, Preferences: fallback, Job: job,
		})
	})
	t.Run("matching_checked_variant_publishes_offers_and_preferences", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		assertStatusVisibility(t, m.Status(), ready)
	})
	t.Run("failed_check_keeps_timestamp_without_offer", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		m.latest, m.checkFailed = releaseInfo{}, true
		want := available
		want.CheckedAt, want.CheckFailed = &checked, true
		assertStatusVisibility(t, m.Status(), want)
	})
	t.Run("stale_variant_hides_cache_but_keeps_entware_history", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		m.variant = "lite"
		assertStatusVisibility(t, m.Status(), available)
	})
	t.Run("unchecked_variant_hides_cache", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, time.Time{})
		m.latest = releaseInfo{}
		assertStatusVisibility(t, m.Status(), available)
	})
	t.Run("unreadable_preferences_use_defaults_without_hiding_offer", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		path := filepath.Join(m.dir, "preferences.json")
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		want := ready
		want.Preferences = Preferences{Time: "04:00", MigrateToPackage: preferenceBool(true)}
		assertStatusVisibility(t, m.Status(), want)
	})
	t.Run("native_history_requires_current_variant_confirmation", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		m.platform = "openwrt"
		m.rollbackReady = releaseIdentity{tag: "v2.4.0", variant: "lite"}
		assertStatusVisibility(t, m.Status(), ready)

		m.variant = "lite"
		want := available
		want.Previous = ""
		assertStatusVisibility(t, m.Status(), want)
	})
	t.Run("concurrent_cache_reads_are_consistent", func(t *testing.T) {
		m := newStatusVisibilityFixture(t, checked)
		nextCheck := checked.Add(time.Minute)
		start, done := make(chan struct{}), make(chan struct{})
		go func() {
			defer close(done)
			<-start
			for i := range 32 {
				m.mu.Lock()
				if i%2 == 0 {
					m.latest, m.checked, m.checkFailed = releaseInfo{}, nextCheck, true
				} else {
					m.latest, m.checked, m.checkFailed = releaseInfo{tag: "v2.6.0"}, checked, false
				}
				m.mu.Unlock()
				runtime.Gosched()
			}
		}()
		close(start)
		defer func() {
			const writerTimeout = 5 * time.Second
			select {
			case <-done:
			case <-time.After(writerTimeout):
				t.Errorf("cache writer did not finish within %s", writerTimeout)
			}
		}()

		failed := available
		failed.CheckedAt, failed.CheckFailed = &nextCheck, true
		for range 32 {
			got := m.Status()
			if got.CheckFailed {
				assertStatusVisibility(t, got, failed)
			} else {
				assertStatusVisibility(t, got, ready)
			}
		}
	})
}

func newStatusVisibilityFixture(t *testing.T, checked time.Time) *Manager {
	t.Helper()
	dir := t.TempDir()
	m := &Manager{
		dir: dir, prefix: dir, shell: filepath.Join(dir, "no-shell"),
		metadata: filepath.Join(dir, "install"), platform: "entware",
		variant: "full", checked: checked, latest: releaseInfo{tag: "v2.6.0"},
	}
	writeStatusVisibilityFile(t, m, "install", "current v2.5.0\nvariant full\nprevious v2.4.0\nprevious_variant lite\n")
	writeStatusVisibilityFile(t, m, "preferences.json", `{"enabled":true,"time":"06:20"}`)
	writeStatusVisibilityFile(t, m, "job", "success v2.4.0\n")
	return m
}

func writeStatusVisibilityFile(t *testing.T, m *Manager, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(m.dir, name), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertStatusVisibility(t *testing.T, got, want Status) {
	t.Helper()
	if want.Available {
		if _, err := time.Parse(time.RFC3339, got.RouterTime); err != nil {
			t.Errorf("router time = %q, want RFC3339 time", got.RouterTime)
		}
		got.RouterTime = ""
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("update status = %+v, want %+v", got, want)
	}
}
