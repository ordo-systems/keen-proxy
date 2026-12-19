package update

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func writeUpdateAdmissionFixture(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestCheckedUpdateAdmissionRegression(t *testing.T) {
	t.Run("nil_manager", func(t *testing.T) {
		var m *Manager
		if err := m.Start("v0.5.0", false); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("Start = %v, want unavailable", err)
		}
	})

	launchErr := errors.New("synthetic start rejection")
	for _, tt := range []struct {
		name, target, variant string
		marker, contents      string
		rawOnly               bool
		uninstalled           bool
		rollback, migrate     bool
		wantErr               error
	}{
		{name: "package_owner_precedes_missing_install", target: "v0.5.0", marker: "package-owner", contents: "keenproxy\n", uninstalled: true, wantErr: ErrPackageManaged},
		{name: "transaction_precedes_invalid_target", target: "v9.0.0", marker: "migration-in-progress", wantErr: ErrBusy},
		{name: "missing_install", target: "v0.5.0", uninstalled: true, wantErr: ErrUnavailable},
		{name: "empty_unchecked_candidate", variant: "lite", wantErr: ErrTarget},
		{name: "stale_update", target: "v0.6.0", wantErr: ErrTarget},
		{name: "rollback_target_not_latest", target: "v0.5.0", rollback: true, wantErr: ErrTarget},
		{name: "checked_rollback_reports_preferences_failure", target: "v0.3.0", rollback: true},
		{name: "migration_target_before_feed_check", target: "v0.6.0", migrate: true, wantErr: ErrTarget},
		{name: "checked_migration_requires_feed", target: "v0.5.0", migrate: true, wantErr: ErrMigrationUnavailable},
		{name: "default_migration_requires_package_assets", target: "v0.5.0", wantErr: ErrMigrationUnavailable, rawOnly: false},
		{name: "checked_update_preserves_identity_and_error", target: "v0.5.0", rawOnly: true, wantErr: launchErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			metadata := filepath.Join(dir, "installed")
			if !tt.uninstalled {
				writeUpdateAdmissionFixture(t, metadata, "current v0.4.0\nvariant full\nprevious v0.3.0\nprevious_variant lite\n")
			}
			if tt.marker != "" {
				writeUpdateAdmissionFixture(t, filepath.Join(dir, tt.marker), tt.contents)
			}
			if tt.rawOnly {
				writeUpdateAdmissionFixture(t, filepath.Join(dir, "raw-only"), "1\n")
			}
			variant := tt.variant
			if variant == "" {
				variant = "full"
			}
			// A regular file cannot hold preferences. Even an admitted rollback
			// must stop on the read error before saving or calling a launcher.
			m := &Manager{metadata: metadata, dir: metadata, prefix: dir, latest: releaseInfo{tag: "v0.5.0"}, variant: variant}
			starts := 0
			m.start = func(current installState, target releaseIdentity) error {
				starts++
				if current.Current != "v0.4.0" || current.Variant != "full" ||
					target != (releaseIdentity{tag: "v0.5.0", variant: "full"}) {
					t.Errorf("start got installation %+v and target %+v", current, target)
				}
				return launchErr
			}
			var err error
			if tt.migrate {
				err = m.MigrateToPackage(tt.target)
			} else {
				err = m.Start(tt.target, tt.rollback)
			}
			if tt.wantErr == nil {
				var pathErr *os.PathError
				if !errors.As(err, &pathErr) || pathErr.Path != filepath.Join(metadata, "preferences.json") {
					t.Errorf("rollback = %v, want preferences read error", err)
				}
			} else if !errors.Is(err, tt.wantErr) {
				t.Errorf("operation = %v, want %v", err, tt.wantErr)
			}
			wantStarts := 0
			if tt.wantErr == launchErr {
				wantStarts = 1
			}
			if starts != wantStarts {
				t.Errorf("start count = %d, want %d", starts, wantStarts)
			}
		})
	}
}

func TestScheduledUpdateAdmissionRegression(t *testing.T) {
	at := time.Date(2026, 11, 7, 4, 30, 59, 0, time.FixedZone("test-local", 3*60*60))
	for _, tt := range []struct {
		name, prefs, releaseTag string
		blockEarly, blockLate   bool
		cancelAtCheck           bool
		first, second           time.Time
		want                    []string
	}{
		{name: "ownership_blocks_before_clock_and_check", prefs: `{"enabled":true,"time":"04:30"}`, blockEarly: true},
		{name: "unreadable_preferences_stop_before_clock"},
		{name: "wrong_minute_skips_check", prefs: `{"enabled":true,"time":"04:30"}`, first: at.Add(-time.Minute), want: []string{"clock"}},
		{name: "attempted_today_skips_check", prefs: `{"enabled":true,"time":"04:30","attempt_date":"2026-11-07"}`, want: []string{"clock"}},
		{name: "cancellation_during_check_skips_recheck", prefs: `{"enabled":true,"time":"04:30"}`, releaseTag: "v0.5.0", cancelAtCheck: true, second: at.Add(time.Second), want: []string{"clock", "check"}},
		{name: "ownership_rechecked_after_refresh", prefs: `{"enabled":true,"time":"04:30"}`, releaseTag: "v0.5.0", blockLate: true, second: at.Add(time.Second), want: []string{"clock", "check"}},
		{name: "refresh_crosses_minute", prefs: `{"enabled":true,"time":"04:30"}`, releaseTag: "v0.5.0", second: at.Add(time.Second), want: []string{"clock", "check", "clock"}},
		{name: "refresh_finds_no_newer_release", prefs: `{"enabled":true,"time":"04:30"}`, releaseTag: "v0.4.0", want: []string{"clock", "check", "clock"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			metadata := filepath.Join(dir, "installed")
			const installation = "current v0.4.0\nvariant full\n"
			writeUpdateAdmissionFixture(t, metadata, installation)
			if tt.blockEarly {
				writeUpdateAdmissionFixture(t, filepath.Join(dir, "package-install-in-progress"), "")
			}
			var blockedMetadata string
			if tt.blockLate {
				blocked := filepath.Join(dir, "blocked-installation")
				if err := os.Mkdir(blocked, 0700); err != nil {
					t.Fatal(err)
				}
				blockedMetadata = filepath.Join(blocked, "installed")
				writeUpdateAdmissionFixture(t, blockedMetadata, installation)
				writeUpdateAdmissionFixture(t, filepath.Join(blocked, "package-install-in-progress"), "")
			}
			prefs := filepath.Join(dir, "preferences.json")
			if tt.prefs == "" {
				if err := os.Mkdir(prefs, 0700); err != nil {
					t.Fatal(err)
				}
			} else {
				writeUpdateAdmissionFixture(t, prefs, tt.prefs)
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var steps []string
			m := &Manager{metadata: metadata, dir: dir, arch: "arm64", log: slog.New(slog.DiscardHandler)}
			m.client = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
				steps = append(steps, "check")
				if r.Method != http.MethodGet || r.URL.String() != "https://api.github.com/repos/ordo-systems/keen-proxy/releases/latest" || tt.releaseTag == "" {
					t.Errorf("unexpected release check: %s %s", r.Method, r.URL)
					return nil, errors.New("no synthetic release")
				}
				if tt.cancelAtCheck {
					go cancel()
					<-ctx.Done()
					if !errors.Is(r.Context().Err(), context.Canceled) {
						t.Error("release check did not inherit service cancellation")
					}
				}
				if blockedMetadata != "" {
					// Switch to the pre-seeded state without writing a marker during the check.
					m.metadata = blockedMetadata
				}
				body := releaseAssetBody(tt.releaseTag, "keenproxy-linux-arm64", "SHA256SUMS", "S99keenproxy", "install.sh")
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			m.start = func(installState, releaseIdentity) error {
				steps = append(steps, "start")
				return errors.New("scheduled admission unexpectedly reached start")
			}
			first, second := tt.first, tt.second
			if first.IsZero() {
				first = at
			}
			if second.IsZero() {
				second = first
			}
			if retry := m.scheduled(ctx, func() time.Time {
				steps = append(steps, "clock")
				current := first
				first = second
				return current
			}); retry {
				t.Error("scheduled a retry without an attempted start")
			}
			if !slices.Equal(steps, tt.want) {
				t.Errorf("admission steps = %v, want %v", steps, tt.want)
			}
			if tt.prefs != "" {
				got, err := os.ReadFile(prefs)
				if err != nil || string(got) != tt.prefs {
					t.Errorf("skipped update changed preferences: got %q, err %v", got, err)
				}
			}
		})
	}
}
