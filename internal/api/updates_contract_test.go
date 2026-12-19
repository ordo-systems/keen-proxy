package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/update"
)

type packageDefaultRoundTripFunc func(*http.Request) (*http.Response, error)

func (f packageDefaultRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newDemoHTTP() (*Server, *model.Config) {
	cfg := &model.Config{}
	cfg.Defaults()
	ui := fstest.MapFS{"index.html": {Data: []byte("<div id=app>")}}
	return &Server{D: NewDemo(cfg), Token: "secret", UI: ui}, cfg
}

func TestPackageDefaultUpdatePreferencesHTTP(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	if err := os.MkdirAll(share, 0700); err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(share, "release")
	if err := os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600); err != nil {
		t.Fatal(err)
	}
	newServerWithManager := func() *Server {
		m := update.NewAt(metadata, dir, root, "/bin/sh", "arm64", "entware", slog.New(slog.DiscardHandler))
		server, _ := newDemoHTTP()
		server.Updates = m
		return server
	}
	s := newServerWithManager()

	type prefsJSON struct {
		Enabled          bool   `json:"enabled"`
		Time             string `json:"time"`
		MigrateToPackage *bool  `json:"migrate_to_package"`
	}
	type statusJSON struct {
		Available   bool      `json:"available"`
		Preferences prefsJSON `json:"prefs"`
	}
	decode := func(t *testing.T, body string) statusJSON {
		t.Helper()
		var got statusJSON
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("decode status: %v: %s", err, body)
		}
		return got
	}

	w := do(t, s.Handler(), "GET", "/api/updates", "", "secret", lan)
	if w.Code != 200 {
		t.Fatalf("GET updates: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"migrate_to_package":true`) {
		t.Fatalf("initial status did not serialize enabled migration: %s", w.Body)
	}
	if got := decode(t, w.Body.String()); !got.Available || got.Preferences.MigrateToPackage == nil || !*got.Preferences.MigrateToPackage {
		t.Fatalf("initial update status: %+v", got)
	}

	// Explicit false creates the marker, persists enabled/time, and appears in GET.
	w = do(t, s.Handler(), "PUT", "/api/updates/preferences",
		`{"enabled":true,"time":"04:30","migrate_to_package":false}`, "secret", lan)
	if w.Code != 200 {
		t.Fatalf("PUT opt-out: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), `"migrate_to_package":false`) {
		t.Fatalf("PUT opt-out response omitted false: %s", w.Body)
	}
	marker := filepath.Join(share, "raw-only")
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "1\n" {
		t.Fatalf("opt-out marker = %q, %v", raw, err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "preferences.json")); err != nil || strings.Contains(string(raw), "migrate_to_package") {
		t.Fatalf("preferences JSON duplicated migration: %q, %v", raw, err)
	}

	// A schedule-only PUT omitting migrate_to_package preserves false.
	w = do(t, s.Handler(), "PUT", "/api/updates/preferences",
		`{"enabled":true,"time":"05:15"}`, "secret", lan)
	if w.Code != 200 {
		t.Fatalf("schedule PUT: %d %s", w.Code, w.Body)
	}
	got := decode(t, w.Body.String())
	if got.Preferences.Time != "05:15" || !got.Preferences.Enabled ||
		got.Preferences.MigrateToPackage == nil || *got.Preferences.MigrateToPackage {
		t.Fatalf("schedule PUT changed opt-out: %+v", got)
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "1\n" {
		t.Fatalf("schedule PUT changed marker: %q, %v", raw, err)
	}

	// Restart preserves the opt-out and schedule through GET.
	restarted := newServerWithManager()
	w = do(t, restarted.Handler(), "GET", "/api/updates", "", "secret", lan)
	if !strings.Contains(w.Body.String(), `"migrate_to_package":false`) {
		t.Fatalf("restarted GET omitted false: %s", w.Body)
	}
	got = decode(t, w.Body.String())
	if got.Preferences.Time != "05:15" || !got.Preferences.Enabled ||
		got.Preferences.MigrateToPackage == nil || *got.Preferences.MigrateToPackage {
		t.Fatalf("restarted status lost preference: %+v", got)
	}

	// Invalid migration values are rejected without changing the marker.
	for _, body := range []string{
		`{"enabled":true,"time":"05:15","migrate_to_package":null}`,
		`{"enabled":true,"time":"05:15","migrate_to_package":"false"}`,
		`{"enabled":true,"time":"05:15","migrate_to_package":0}`,
	} {
		w = do(t, restarted.Handler(), "PUT", "/api/updates/preferences", body, "secret", lan)
		if w.Code != 400 {
			t.Fatalf("invalid preference %s: %d %s", body, w.Code, w.Body)
		}
	}
	if raw, err := os.ReadFile(marker); err != nil || string(raw) != "1\n" {
		t.Fatalf("invalid PUT changed marker: %q, %v", raw, err)
	}

	// Re-enabling removes the marker and survives another restart.
	w = do(t, restarted.Handler(), "PUT", "/api/updates/preferences",
		`{"enabled":true,"time":"05:15","migrate_to_package":true}`, "secret", lan)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"migrate_to_package":true`) {
		t.Fatalf("PUT re-enable: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("re-enable left marker: %v", err)
	}
	reenabled := newServerWithManager()
	w = do(t, reenabled.Handler(), "GET", "/api/updates", "", "secret", lan)
	got = decode(t, w.Body.String())
	if got.Preferences.MigrateToPackage == nil || !*got.Preferences.MigrateToPackage {
		t.Fatalf("re-enabled status lost preference: %s", w.Body)
	}
}

func TestPackageDefaultRealManagerHTTPDispatch(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	if err := os.MkdirAll(share, 0700); err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(share, "release")
	if err := os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(share, "package-owner"), []byte("keenproxy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := update.NewAt(metadata, dir, root, "/bin/sh", "arm64", "entware", slog.New(slog.DiscardHandler))
	s, _ := newDemoHTTP()
	s.Updates = m
	h := s.Handler()

	var status struct {
		Available      bool            `json:"available"`
		PackageManaged bool            `json:"package_managed"`
		Demo           bool            `json:"demo"`
		Preferences    json.RawMessage `json:"prefs"`
	}
	w := do(t, h, "GET", "/api/updates", "", "secret", lan)
	if w.Code != 200 {
		t.Fatalf("GET real manager updates: %d %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if !status.Available || !status.PackageManaged || status.Demo {
		t.Fatalf("GET real manager status = %+v", status)
	}
	if strings.Contains(string(status.Preferences), "migrate_to_package") {
		t.Fatalf("managed status advertised inapplicable migration preference: %s", status.Preferences)
	}

	for _, tc := range []struct {
		name, body, wantMessage string
		wantStatus              int
	}{
		{
			name: "omitted migration follows Start path", body: `{"target":"v0.5.0"}`,
			wantStatus: 409, wantMessage: "the requested release is no longer available",
		},
		{
			name: "explicit false follows Install path", body: `{"target":"v0.5.0","migrate_to_package":false}`,
			wantStatus: 409, wantMessage: "the requested release is no longer available",
		},
		{
			name: "explicit true rejects migration on managed owner", body: `{"target":"v0.5.0","migrate_to_package":true}`,
			wantStatus: 409, wantMessage: "package migration is unavailable for this installation or release",
		},
		{
			name: "migration cannot combine with rollback", body: `{"target":"v0.5.0","rollback":true,"migrate_to_package":true}`,
			wantStatus: 400, wantMessage: "package migration cannot be combined with rollback",
		},
		{
			name: "migration must be boolean", body: `{"target":"v0.5.0","migrate_to_package":"true"}`,
			wantStatus: 400, wantMessage: "migrate_to_package must be a boolean",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := do(t, h, "POST", "/api/updates/install", tc.body, "secret", lan)
			if w.Code != tc.wantStatus || !strings.Contains(w.Body.String(), tc.wantMessage) {
				t.Fatalf("POST install %s: %d %s, want %d containing %q",
					tc.body, w.Code, w.Body, tc.wantStatus, tc.wantMessage)
			}
		})
	}

	// Managed installs still save routine schedule settings but reject migration preferences.
	if w := do(t, h, "PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:30"}`, "secret", lan); w.Code != 200 {
		t.Fatalf("managed schedule save: %d %s", w.Code, w.Body)
	}
	marker := filepath.Join(share, "raw-only")
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("managed fixture created raw-only marker: %v", err)
	}
	// GET preferences round-trip through PUT because the inapplicable migration field is omitted.
	w = do(t, h, "GET", "/api/updates", "", "secret", lan)
	if w.Code != 200 {
		t.Fatalf("GET managed preferences: %d %s", w.Code, w.Body)
	}
	var roundTrip struct {
		Preferences json.RawMessage `json:"prefs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &roundTrip); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(roundTrip.Preferences), "migrate_to_package") ||
		!strings.Contains(string(roundTrip.Preferences), `"enabled":true`) ||
		!strings.Contains(string(roundTrip.Preferences), `"time":"04:30"`) {
		t.Fatalf("managed GET preferences = %s", roundTrip.Preferences)
	}
	if w := do(t, h, "PUT", "/api/updates/preferences", string(roundTrip.Preferences), "secret", lan); w.Code != 200 {
		t.Fatalf("managed GET preferences round-trip: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("managed round-trip created raw-only marker: %v", err)
	}
	for _, tc := range []struct {
		name, body string
	}{
		{"true", `{"enabled":false,"time":"05:15","migrate_to_package":true}`},
		{"false", `{"enabled":false,"time":"05:15","migrate_to_package":false}`},
	} {
		t.Run("managed_rejects_migration_preference_"+tc.name, func(t *testing.T) {
			w := do(t, h, "PUT", "/api/updates/preferences", tc.body, "secret", lan)
			if w.Code != 409 || !strings.Contains(w.Body.String(), "package-managed") {
				t.Fatalf("managed migration preference: %d %s", w.Code, w.Body)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatalf("rejected migration preference changed marker: %v", err)
			}
			w = do(t, h, "GET", "/api/updates", "", "secret", lan)
			if w.Code != 200 {
				t.Fatalf("GET updates: %d %s", w.Code, w.Body)
			}
			var got struct {
				Preferences struct {
					Enabled          bool   `json:"enabled"`
					Time             string `json:"time"`
					MigrateToPackage *bool  `json:"migrate_to_package"`
				} `json:"prefs"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if !got.Preferences.Enabled || got.Preferences.Time != "04:30" ||
				got.Preferences.MigrateToPackage != nil {
				t.Fatalf("rejected migration preference changed schedule or exposed managed migration status: %+v", got.Preferences)
			}
		})
	}
}

func TestPackageDefaultDemoScheduleAndGuardsHTTP(t *testing.T) {
	oldVersion := releaseVersion
	releaseVersion = "v1.2.3"
	t.Cleanup(func() { releaseVersion = oldVersion })

	newClockedDemoHTTP := func(t *testing.T, start time.Time) (*Server, *time.Time) {
		t.Helper()
		s, _ := newDemoHTTP()
		updates := s.D.(*Demo).demoUpdates()
		clock := start
		updates.mu.Lock()
		updates.now = func() time.Time { return clock }
		updates.mu.Unlock()
		return s, &clock
	}
	type prefsJSON struct {
		Enabled          bool   `json:"enabled"`
		Time             string `json:"time"`
		MigrateToPackage *bool  `json:"migrate_to_package"`
	}
	type demoStatus struct {
		Available                 bool        `json:"available"`
		PackageManaged            bool        `json:"package_managed"`
		PackageMigrationAvailable bool        `json:"package_migration_available"`
		PackageTransactionPending bool        `json:"package_transaction_pending"`
		Current                   string      `json:"current"`
		Previous                  string      `json:"previous"`
		Latest                    string      `json:"latest"`
		CheckedAt                 *time.Time  `json:"checked_at"`
		Preferences               prefsJSON   `json:"prefs"`
		Job                       *update.Job `json:"job"`
	}
	decode := func(t *testing.T, body string) demoStatus {
		t.Helper()
		var got demoStatus
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("decode demo status: %v: %s", err, body)
		}
		return got
	}
	get := func(t *testing.T, h http.Handler) demoStatus {
		t.Helper()
		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		if w.Code != 200 {
			t.Fatalf("GET demo updates: %d %s", w.Code, w.Body)
		}
		return decode(t, w.Body.String())
	}
	request := func(t *testing.T, h http.Handler, method, path, body string, want int) demoStatus {
		t.Helper()
		w := do(t, h, method, path, body, "secret", lan)
		if w.Code != want {
			t.Fatalf("%s %s %s: %d %s, want %d", method, path, body, w.Code, w.Body, want)
		}
		if want >= 400 {
			return demoStatus{}
		}
		return decode(t, w.Body.String())
	}
	rollbackAndTick := func(t *testing.T, h http.Handler, clock *time.Time) demoStatus {
		t.Helper()
		initial := get(t, h)
		if initial.Current != "v1.2.3" || initial.Previous != "v1.2.2" ||
			initial.CheckedAt != nil || initial.Latest != "" {
			t.Fatalf("initial demo status = %+v", initial)
		}
		request(t, h, "POST", "/api/updates/install",
			`{"target":"v1.2.2","rollback":true}`, 202)
		*clock = clock.Add(3 * time.Second)
		rolled := get(t, h)
		if rolled.Current != "v1.2.2" || rolled.PackageManaged || rolled.Latest != "" ||
			rolled.CheckedAt != nil || rolled.Job == nil || rolled.Job.State != "success" {
			t.Fatalf("rolled-back unchecked demo status = %+v", rolled)
		}
		return initial
	}

	t.Run("unchecked_and_running_guards", func(t *testing.T) {
		s, clock := newClockedDemoHTTP(t, time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC))
		h := s.Handler()
		initial := get(t, h)
		if initial.Job != nil {
			t.Fatalf("unexpected initial demo job: %+v", initial.Job)
		}
		request(t, h, "POST", "/api/updates/install",
			`{"target":"v1.2.2","rollback":true}`, 202)
		running := get(t, h)
		if running.Job == nil || running.Job.State != "running" || running.Current != initial.Current {
			t.Fatalf("rollback did not enter running state: %+v", running)
		}
		// Running updates reject schedule and install mutations.
		for _, req := range []struct{ method, path, body string }{
			{"PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:05"}`},
			{"POST", "/api/updates/install", `{"target":"v1.2.3","rollback":true}`},
			{"POST", "/api/updates/install", `{"target":"v1.2.3"}`},
		} {
			request(t, h, req.method, req.path, req.body, 409)
		}
		*clock = clock.Add(3 * time.Second)
		rolled := get(t, h)
		if rolled.Current != "v1.2.2" || rolled.PackageManaged || rolled.Latest != "" ||
			rolled.CheckedAt != nil || rolled.Job == nil || rolled.Job.State != "success" {
			t.Fatalf("rollback completion = %+v", rolled)
		}
		// Without a completed release check, forward installs of every choice are rejected.
		for _, body := range []string{
			`{"target":"v1.2.3"}`,
			`{"target":"v1.2.3","migrate_to_package":false}`,
			`{"target":"v1.2.3","migrate_to_package":true}`,
		} {
			request(t, h, "POST", "/api/updates/install", body, 409)
		}
		after := get(t, h)
		if after.Current != "v1.2.2" || after.Job == nil || after.Job.State != "success" {
			t.Fatalf("rejected unchecked installs changed demo state: %+v", after)
		}
		checked := request(t, h, "POST", "/api/updates/check", `{}`, 200)
		if checked.CheckedAt == nil || checked.Latest != "v1.2.3" || !checked.PackageMigrationAvailable {
			t.Fatalf("demo check did not offer release: %+v", checked)
		}
	})

	t.Run("scheduled_default_migration_without_panel", func(t *testing.T) {
		s, clock := newClockedDemoHTTP(t, time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC))
		h := s.Handler()
		initial := rollbackAndTick(t, h, clock)
		saved := request(t, h, "PUT", "/api/updates/preferences",
			`{"enabled":true,"time":"04:02"}`, 200)
		if !saved.Preferences.Enabled || saved.Preferences.Time != "04:02" ||
			saved.Preferences.MigrateToPackage == nil || !*saved.Preferences.MigrateToPackage {
			t.Fatalf("saved schedule did not preserve default migration: %+v", saved.Preferences)
		}
		*clock = time.Date(2026, 12, 18, 4, 2, 0, 0, time.UTC)
		scheduled := get(t, h)
		if !scheduled.PackageTransactionPending || scheduled.Available || scheduled.PackageManaged ||
			scheduled.Previous != "" || scheduled.CheckedAt == nil || scheduled.Latest != initial.Current ||
			scheduled.Job == nil || scheduled.Job.State != "running" || scheduled.Job.Target != initial.Current {
			t.Fatalf("scheduled default did not start migration: %+v", scheduled)
		}
		request(t, h, "PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:03"}`, 409)
		request(t, h, "POST", "/api/updates/install", `{"target":"v1.2.3"}`, 409)
		*clock = clock.Add(3 * time.Second)
		managed := get(t, h)
		if !managed.PackageManaged || !managed.Available || managed.PackageTransactionPending ||
			managed.Current != initial.Current || managed.Previous != "" || managed.Latest != "" ||
			managed.PackageMigrationAvailable || !managed.Preferences.Enabled ||
			managed.Preferences.Time != "04:02" || managed.Preferences.MigrateToPackage != nil {
			t.Fatalf("scheduled migration completion = %+v", managed)
		}
	})

	t.Run("scheduled_saved_opt_out_runs_raw", func(t *testing.T) {
		s, clock := newClockedDemoHTTP(t, time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC))
		h := s.Handler()
		initial := rollbackAndTick(t, h, clock)
		saved := request(t, h, "PUT", "/api/updates/preferences",
			`{"enabled":true,"time":"04:02","migrate_to_package":false}`, 200)
		if !saved.Preferences.Enabled || saved.Preferences.Time != "04:02" ||
			saved.Preferences.MigrateToPackage == nil || *saved.Preferences.MigrateToPackage {
			t.Fatalf("saved opt-out schedule = %+v", saved.Preferences)
		}
		*clock = time.Date(2026, 12, 18, 4, 2, 0, 0, time.UTC)
		scheduled := get(t, h)
		if scheduled.PackageManaged || scheduled.PackageTransactionPending || !scheduled.Available ||
			scheduled.Job == nil || scheduled.Job.State != "running" || scheduled.Job.Target != initial.Current ||
			scheduled.Preferences.MigrateToPackage == nil || *scheduled.Preferences.MigrateToPackage {
			t.Fatalf("scheduled opt-out did not start raw update: %+v", scheduled)
		}
		*clock = clock.Add(3 * time.Second)
		rawDone := get(t, h)
		if rawDone.Current != initial.Current || rawDone.PackageManaged || !rawDone.Available ||
			rawDone.Job == nil || rawDone.Job.State != "success" ||
			rawDone.Preferences.MigrateToPackage == nil || *rawDone.Preferences.MigrateToPackage {
			t.Fatalf("scheduled opt-out raw completion = %+v", rawDone)
		}
	})
}

func TestPackageDefaultMigrationPreferenceErrorHTTP(t *testing.T) {
	newManagerServer := func(t *testing.T, marker string, pending bool) (*Server, string) {
		t.Helper()
		root := t.TempDir()
		share := filepath.Join(root, "share/keenproxy")
		dir := filepath.Join(root, "var/lib/keenproxy/updates")
		if err := os.MkdirAll(share, 0700); err != nil {
			t.Fatal(err)
		}
		metadata := filepath.Join(share, "release")
		if err := os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(share, "raw-only")
		if marker != "" {
			if err := os.WriteFile(path, []byte(marker), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if pending {
			if err := os.WriteFile(filepath.Join(share, "package-install-in-progress"), nil, 0600); err != nil {
				t.Fatal(err)
			}
		}
		m := update.NewAt(metadata, dir, root, "/bin/sh", "arm64", "entware", slog.New(slog.DiscardHandler))
		s, _ := newDemoHTTP()
		s.Updates = m
		return s, path
	}
	useTransport := func(t *testing.T, calls *int, body string, fail bool) {
		t.Helper()
		original := http.DefaultTransport
		http.DefaultTransport = packageDefaultRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			*calls = *calls + 1
			if fail {
				return nil, errors.New("unexpected network request")
			}
			if r.URL.String() != "https://api.github.com/repos/ordo-systems/keen-proxy/releases/latest" {
				return nil, errors.New("unexpected release source")
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(body)),
			}, nil
		})
		t.Cleanup(func() { http.DefaultTransport = original })
	}

	t.Run("invalid_marker_flag_and_no_network", func(t *testing.T) {
		var calls int
		useTransport(t, &calls, "", true)
		s, marker := newManagerServer(t, "0\n", false)
		h := s.Handler()

		for _, req := range []struct{ method, path, body string }{
			{"GET", "/api/updates", ""},
			{"POST", "/api/updates/check", "{}"},
		} {
			w := do(t, h, req.method, req.path, req.body, "secret", lan)
			if w.Code != 200 {
				t.Fatalf("%s %s: %d %s", req.method, req.path, w.Code, w.Body)
			}
			body := w.Body.String()
			if !strings.Contains(body, `"migration_preference_error":true`) ||
				!strings.Contains(body, `"available":false`) ||
				strings.Contains(body, marker) || strings.Contains(body, "marker content") ||
				strings.Contains(body, "raw-only migration marker") {
				t.Fatalf("%s %s status is not a safe flag: %s", req.method, req.path, body)
			}
		}
		if calls != 0 {
			t.Fatalf("blocked status/check made %d release network requests", calls)
		}
		for _, req := range []struct{ method, path, body string }{
			{"PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:30"}`},
			{"POST", "/api/updates/install", `{"target":"v0.5.0"}`},
		} {
			w := do(t, h, req.method, req.path, req.body, "secret", lan)
			if w.Code != 409 {
				t.Fatalf("%s %s: %d %s, want 409", req.method, req.path, w.Code, w.Body)
			}
			body := w.Body.String()
			if strings.Contains(body, marker) || strings.Contains(body, "marker content") {
				t.Fatalf("%s %s leaked marker details: %s", req.method, req.path, body)
			}
		}
		if calls != 0 {
			t.Fatalf("blocked mutations made %d release network requests", calls)
		}
	})

	t.Run("absent_marker_omits_flag", func(t *testing.T) {
		var calls int
		useTransport(t, &calls,
			`{"tag_name":"v0.5.0","assets":[`+
				`{"name":"keenproxy-linux-arm64","state":"uploaded"},`+
				`{"name":"S99keenproxy","state":"uploaded"},`+
				`{"name":"install.sh","state":"uploaded"},`+
				`{"name":"SHA256SUMS","state":"uploaded"}]}`, false)
		s, marker := newManagerServer(t, "", false)
		h := s.Handler()

		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		if w.Code != 200 {
			t.Fatalf("GET updates: %d %s", w.Code, w.Body)
		}
		if body := w.Body.String(); !strings.Contains(body, `"available":true`) ||
			strings.Contains(body, "migration_preference_error") || strings.Contains(body, marker) {
			t.Fatalf("absent marker status = %s", body)
		}
		if calls != 0 {
			t.Fatalf("GET status made %d release network requests", calls)
		}
		w = do(t, h, "POST", "/api/updates/check", `{}`, "secret", lan)
		if w.Code != 200 {
			t.Fatalf("POST check: %d %s", w.Code, w.Body)
		}
		body := w.Body.String()
		if !strings.Contains(body, `"latest":"v0.5.0"`) ||
			strings.Contains(body, "migration_preference_error") || strings.Contains(body, marker) {
			t.Fatalf("absent marker check status = %s", body)
		}
		if calls != 1 {
			t.Fatalf("normal check made %d release network requests, want 1", calls)
		}
	})

	t.Run("transaction_precedence_keeps_safe_flag", func(t *testing.T) {
		var calls int
		useTransport(t, &calls, "", true)
		s, marker := newManagerServer(t, "0\n", true)
		h := s.Handler()
		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		if w.Code != 200 {
			t.Fatalf("GET updates: %d %s", w.Code, w.Body)
		}
		body := w.Body.String()
		if !strings.Contains(body, `"package_transaction_pending":true`) ||
			!strings.Contains(body, `"migration_preference_error":true`) ||
			!strings.Contains(body, `"available":false`) ||
			strings.Contains(body, marker) || strings.Contains(body, "marker content") {
			t.Fatalf("transaction precedence status = %s", body)
		}
		if calls != 0 {
			t.Fatalf("transaction-blocked status made %d release network requests", calls)
		}
	})
}

func TestPackageDefaultInvalidMarkerHTTP(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	if err := os.MkdirAll(share, 0700); err != nil {
		t.Fatal(err)
	}
	metadata := filepath.Join(share, "release")
	if err := os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(share, "raw-only")
	if err := os.WriteFile(marker, []byte("0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	m := update.NewAt(metadata, dir, root, "/bin/sh", "arm64", "entware",
		slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	s, _ := newDemoHTTP()
	s.Updates = m
	h := s.Handler()

	for _, req := range []struct {
		method, path, body string
		want               int
	}{
		{"GET", "/api/updates", "", 200},
		{"PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:30"}`, 409},
		{"POST", "/api/updates/install", `{"target":"v0.5.0"}`, 409},
		{"PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:30"}`, 409},
	} {
		w := do(t, h, req.method, req.path, req.body, "secret", lan)
		if w.Code != req.want {
			t.Fatalf("%s %s: %d %s", req.method, req.path, w.Code, w.Body)
		}
		if req.want != 409 {
			continue
		}
		body := w.Body.String()
		if !strings.Contains(body, "raw-only migration marker") || !strings.Contains(body, "repair or remove") ||
			strings.Contains(body, "managed installation") || strings.Contains(body, marker) ||
			strings.Contains(body, "marker content") {
			t.Fatalf("%s %s error is not distinct and safe: %s", req.method, req.path, body)
		}
	}
	if got := strings.Count(logs.String(), `"level":"WARN"`); got != 1 {
		t.Fatalf("marker warnings = %d, want 1: %s", got, logs.String())
	}
	if !strings.Contains(logs.String(), marker) || !strings.Contains(logs.String(), "marker content") {
		t.Fatalf("local warning lacks path or cause: %s", logs.String())
	}

	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	w := do(t, h, "PUT", "/api/updates/preferences", `{"enabled":false,"time":"04:00"}`, "secret", lan)
	if w.Code != 200 {
		t.Fatalf("PUT after marker recovery: %d %s", w.Code, w.Body)
	}
}

func TestPackageDefaultDemoUpdatesHTTP(t *testing.T) {
	oldVersion := releaseVersion
	releaseVersion = "v1.2.3"
	t.Cleanup(func() { releaseVersion = oldVersion })
	s, _ := newDemoHTTP()
	demo := s.D.(*Demo)
	updates := demo.demoUpdates()
	clock := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	updates.mu.Lock()
	updates.now = func() time.Time { return clock }
	updates.checkedAt = clock
	updates.mu.Unlock()
	h := s.Handler()

	type prefsJSON struct {
		Enabled          bool   `json:"enabled"`
		Time             string `json:"time"`
		MigrateToPackage *bool  `json:"migrate_to_package"`
	}
	type statusJSON struct {
		Available                 bool        `json:"available"`
		Demo                      bool        `json:"demo"`
		PackageManaged            bool        `json:"package_managed"`
		PackageMigrationAvailable bool        `json:"package_migration_available"`
		PackageTransactionPending bool        `json:"package_transaction_pending"`
		Current                   string      `json:"current"`
		Previous                  string      `json:"previous"`
		Latest                    string      `json:"latest"`
		Preferences               prefsJSON   `json:"prefs"`
		Job                       *update.Job `json:"job"`
	}
	decode := func(t *testing.T, body string) statusJSON {
		t.Helper()
		var got statusJSON
		if err := json.Unmarshal([]byte(body), &got); err != nil {
			t.Fatalf("decode demo status: %v: %s", err, body)
		}
		return got
	}
	get := func(t *testing.T) statusJSON {
		t.Helper()
		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		if w.Code != 200 {
			t.Fatalf("GET demo updates: %d %s", w.Code, w.Body)
		}
		return decode(t, w.Body.String())
	}

	initial := get(t)
	if !initial.Available || !initial.Demo || initial.PackageManaged ||
		initial.PackageMigrationAvailable || initial.PackageTransactionPending ||
		initial.Current != "v1.2.3" || initial.Previous != "v1.2.2" || initial.Latest != "" ||
		initial.Preferences.Enabled || initial.Preferences.Time != "04:00" ||
		initial.Preferences.MigrateToPackage == nil || !*initial.Preferences.MigrateToPackage || initial.Job != nil {
		t.Fatalf("initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	}
	build := func(t *testing.T) (string, string) {
		t.Helper()
		w := do(t, h, "GET", "/api/status", "", "secret", lan)
		if w.Code != 200 {
			t.Fatalf("GET demo status: %d %s", w.Code, w.Body)
		}
		var got struct {
			Build struct {
				Version, Revision, Variant, Arch string
			} `json:"build"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.Build.Variant != "lite" || got.Build.Arch != "arm64" {
			t.Fatalf("demo build identity = %+v", got.Build)
		}
		return got.Build.Version, got.Build.Revision
	}
	if version, revision := build(t); version != "v1.2.3" || revision != "sim123" {
		t.Fatalf("initial demo build = %q %q", version, revision)
	}
	if w := do(t, h, "POST", "/api/updates/check", `{}`, "secret", lan); w.Code != 200 {
		t.Fatalf("demo check: %d %s", w.Code, w.Body)
	}

	save := func(t *testing.T, body string) statusJSON {
		t.Helper()
		w := do(t, h, "PUT", "/api/updates/preferences", body, "secret", lan)
		if w.Code != 200 {
			t.Fatalf("demo save: %d %s", w.Code, w.Body)
		}
		return decode(t, w.Body.String())
	}
	if got := save(t, `{"enabled":false,"time":"04:00","migrate_to_package":false}`); got.Preferences.MigrateToPackage == nil || *got.Preferences.MigrateToPackage {
		t.Fatalf("demo opt-out not saved: %+v", got)
	}
	if got := save(t, `{"enabled":false,"time":"04:00"}`); got.Preferences.MigrateToPackage == nil || *got.Preferences.MigrateToPackage {
		t.Fatalf("demo schedule save lost opt-out: %+v", got)
	}

	install := func(t *testing.T, body string) statusJSON {
		t.Helper()
		w := do(t, h, "POST", "/api/updates/install", body, "secret", lan)
		if w.Code != 202 {
			t.Fatalf("demo install: %d %s", w.Code, w.Body)
		}
		return decode(t, w.Body.String())
	}
	// Rollback runs raw and remains managed=false after completion.
	pending := install(t, `{"target":"v1.2.2","rollback":true}`)
	if pending.Job == nil || pending.Job.State != "running" || pending.PackageManaged {
		t.Fatalf("demo rollback did not start raw: %+v", pending)
	}
	clock = clock.Add(3 * time.Second)
	rolledBack := get(t)
	if rolledBack.Current != "v1.2.2" || rolledBack.Previous != "v1.2.3" ||
		rolledBack.PackageManaged || !rolledBack.PackageMigrationAvailable || rolledBack.Latest != "v1.2.3" {
		t.Fatalf("demo rollback completion: %+v", rolledBack)
	}
	if version, revision := build(t); version != "v1.2.2" || revision != "sim122" {
		t.Fatalf("rolled-back demo build = %q %q", version, revision)
	}
	// Omitted migration follows saved false and keeps the installation raw.
	rawUpdate := install(t, `{"target":"v1.2.3"}`)
	if rawUpdate.PackageTransactionPending || !rawUpdate.Available {
		t.Fatalf("demo raw update used migration: %+v", rawUpdate)
	}
	clock = clock.Add(3 * time.Second)
	rawDone := get(t)
	if rawDone.Current != "v1.2.3" || rawDone.PackageManaged || rawDone.Preferences.MigrateToPackage == nil ||
		*rawDone.Preferences.MigrateToPackage {
		t.Fatalf("demo raw update completion: %+v", rawDone)
	}
	// Roll back again, re-enable migration, and migrate explicitly.
	install(t, `{"target":"v1.2.2","rollback":true}`)
	clock = clock.Add(3 * time.Second)
	save(t, `{"enabled":false,"time":"04:00","migrate_to_package":true}`)
	migrating := install(t, `{"target":"v1.2.3","migrate_to_package":true}`)
	if !migrating.PackageTransactionPending || migrating.Available || migrating.PackageManaged ||
		migrating.Previous != "" || migrating.Job == nil || migrating.Job.State != "running" {
		t.Fatalf("demo migration did not enter pending state: %+v", migrating)
	}
	clock = clock.Add(3 * time.Second)
	managed := get(t)
	if !managed.PackageManaged || !managed.Available || managed.Previous != "" || managed.Latest != "" ||
		managed.PackageMigrationAvailable || managed.PackageTransactionPending {
		t.Fatalf("demo migration completion: %+v", managed)
	}
	if w := do(t, h, "PUT", "/api/updates/preferences",
		`{"enabled":false,"time":"04:00","migrate_to_package":false}`, "secret", lan); w.Code != 409 {
		t.Fatalf("demo package-managed migration preference: %d %s", w.Code, w.Body)
	}
	if w := do(t, h, "POST", "/api/updates/install",
		`{"target":"v1.2.2","rollback":true}`, "secret", lan); w.Code != 409 {
		t.Fatalf("demo package-managed rollback: %d %s", w.Code, w.Body)
	}
	if got := save(t, `{"enabled":false,"time":"04:00"}`); got.Preferences.MigrateToPackage != nil {
		t.Fatalf("demo package-managed schedule save exposed migration preference: %+v", got)
	}
}
