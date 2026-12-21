package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/demo"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/update"
	"github.com/stretchr/testify/require"
)

func TestUpdatePermissions(t *testing.T) {
	s, d := newServer()
	d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
	h := s.Handler()
	for _, tc := range []struct {
		name, method, path, body, token, origin string
		want                                    int
	}{
		{"trusted status", "GET", "/api/updates", "", "", "", 200},
		{"trusted check", "POST", "/api/updates/check", "{}", "", "", 200},
		{"install requires token", "POST", "/api/updates/install", `{"target":"v0.4.0"}`, "", "", 403},
		{"preferences require token", "PUT", "/api/updates/preferences", `{"time":"04:00"}`, "", "", 403},
		{"blocks cross-origin install", "POST", "/api/updates/install", `{"target":"v0.4.0"}`, "secret", "http://evil.example", 403},
		{"demo cannot configure updates", "PUT", "/api/updates/preferences", `{"time":"04:00"}`, "secret", "", 409},
		{"invalid schedule is rejected", "PUT", "/api/updates/preferences", `{"time":7}`, "secret", "", 400},
		{"demo cannot install", "POST", "/api/updates/install", `{"target":"v0.4.0"}`, "secret", "", 409},
		{"migration requires token", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true}`, "", "", 403},
		{"blocks cross-origin migration", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true}`, "secret", "http://evil.example", 403},
		{"demo cannot migrate", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true}`, "secret", "", 409},
		{"migration false preserves old behavior", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":false}`, "secret", "", 409},
		{"migration must be boolean", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":"true"}`, "secret", "", 400},
		{"migration cannot be null", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":null}`, "secret", "", 400},
		{"cannot migrate and roll back", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true,"rollback":true}`, "secret", "", 400},
		{"cannot supply a package source", "POST", "/api/updates/install", `{"target":"v0.4.0","migrate_to_package":true,"url":"https://other.invalid/feed"}`, "secret", "", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Host = routerHost
			r.RemoteAddr = lan
			r.Header.Set("Content-Type", "application/json")
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			require.Equal(t, tc.want, w.Code, "body: %s", w.Body)
		})
	}
}

func TestUpdateErrorsDoNotExposeInstallerDetails(t *testing.T) {
	s, _ := newServer()
	w := httptest.NewRecorder()
	s.updateError(w, errors.New("private installer error"))
	require.Equal(t, 500, w.Code, "internal error was not safely reported: %s", w.Body)
	require.NotContains(t, w.Body.String(), "private installer error", "internal error was not safely reported")
	w = httptest.NewRecorder()
	s.updateError(w, update.ErrPreferences)
	require.Equal(t, 400, w.Code, "invalid preferences")
}

type packageDefaultRoundTripFunc func(*http.Request) (*http.Response, error)

func (f packageDefaultRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newDemoHTTP() (*Server, *model.Config) {
	cfg := &model.Config{}
	cfg.Defaults()
	ui := fstest.MapFS{"index.html": {Data: []byte("<div id=app>")}}
	return &Server{D: demo.New(cfg), Token: "secret", UI: ui}, cfg
}

func TestPackageDefaultUpdatePreferencesHTTP(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	require.NoError(t, os.MkdirAll(share, 0700))
	metadata := filepath.Join(share, "release")
	require.NoError(t, os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600))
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
		require.NoError(t, json.Unmarshal([]byte(body), &got), "decode status: %s", body)
		return got
	}

	w := do(t, s.Handler(), "GET", "/api/updates", "", "secret", lan)
	require.Equal(t, 200, w.Code, "GET updates: %s", w.Body)
	require.Contains(t, w.Body.String(), `"migrate_to_package":true`, "initial status did not serialize enabled migration")
	got := decode(t, w.Body.String())
	require.True(t, got.Available, "initial update status: %+v", got)
	require.NotNil(t, got.Preferences.MigrateToPackage, "initial update status: %+v", got)
	require.True(t, *got.Preferences.MigrateToPackage, "initial update status: %+v", got)

	// Explicit false creates the marker, persists enabled/time, and appears in GET.
	w = do(t, s.Handler(), "PUT", "/api/updates/preferences",
		`{"enabled":true,"time":"04:30","migrate_to_package":false}`, "secret", lan)
	require.Equal(t, 200, w.Code, "PUT opt-out: %s", w.Body)
	require.Contains(t, w.Body.String(), `"migrate_to_package":false`, "PUT opt-out response omitted false")
	marker := filepath.Join(share, "raw-only")
	raw, err := os.ReadFile(marker)
	require.NoError(t, err, "opt-out marker")
	require.Equal(t, "1\n", string(raw), "opt-out marker")
	raw, err = os.ReadFile(filepath.Join(dir, "preferences.json"))
	require.NoError(t, err, "preferences JSON")
	require.NotContains(t, string(raw), "migrate_to_package", "preferences JSON duplicated migration")

	// A schedule-only PUT omitting migrate_to_package preserves false.
	w = do(t, s.Handler(), "PUT", "/api/updates/preferences",
		`{"enabled":true,"time":"05:15"}`, "secret", lan)
	require.Equal(t, 200, w.Code, "schedule PUT: %s", w.Body)
	got = decode(t, w.Body.String())
	require.Equal(t, "05:15", got.Preferences.Time, "schedule PUT changed opt-out: %+v", got)
	require.True(t, got.Preferences.Enabled, "schedule PUT changed opt-out: %+v", got)
	require.NotNil(t, got.Preferences.MigrateToPackage, "schedule PUT changed opt-out: %+v", got)
	require.False(t, *got.Preferences.MigrateToPackage, "schedule PUT changed opt-out: %+v", got)
	raw, err = os.ReadFile(marker)
	require.NoError(t, err, "schedule PUT changed marker")
	require.Equal(t, "1\n", string(raw), "schedule PUT changed marker")

	// Restart preserves the opt-out and schedule through GET.
	restarted := newServerWithManager()
	w = do(t, restarted.Handler(), "GET", "/api/updates", "", "secret", lan)
	require.Contains(t, w.Body.String(), `"migrate_to_package":false`, "restarted GET omitted false")
	got = decode(t, w.Body.String())
	require.Equal(t, "05:15", got.Preferences.Time, "restarted status lost preference: %+v", got)
	require.True(t, got.Preferences.Enabled, "restarted status lost preference: %+v", got)
	require.NotNil(t, got.Preferences.MigrateToPackage, "restarted status lost preference: %+v", got)
	require.False(t, *got.Preferences.MigrateToPackage, "restarted status lost preference: %+v", got)

	// Invalid migration values are rejected without changing the marker.
	for _, body := range []string{
		`{"enabled":true,"time":"05:15","migrate_to_package":null}`,
		`{"enabled":true,"time":"05:15","migrate_to_package":"false"}`,
		`{"enabled":true,"time":"05:15","migrate_to_package":0}`,
	} {
		w = do(t, restarted.Handler(), "PUT", "/api/updates/preferences", body, "secret", lan)
		require.Equal(t, 400, w.Code, "invalid preference %s: %s", body, w.Body)
	}
	raw, err = os.ReadFile(marker)
	require.NoError(t, err, "invalid PUT changed marker")
	require.Equal(t, "1\n", string(raw), "invalid PUT changed marker")

	// Re-enabling removes the marker and survives another restart.
	w = do(t, restarted.Handler(), "PUT", "/api/updates/preferences",
		`{"enabled":true,"time":"05:15","migrate_to_package":true}`, "secret", lan)
	require.Equal(t, 200, w.Code, "PUT re-enable: %s", w.Body)
	require.Contains(t, w.Body.String(), `"migrate_to_package":true`, "PUT re-enable")
	_, err = os.Stat(marker)
	require.ErrorIs(t, err, os.ErrNotExist, "re-enable left marker")
	reenabled := newServerWithManager()
	w = do(t, reenabled.Handler(), "GET", "/api/updates", "", "secret", lan)
	got = decode(t, w.Body.String())
	require.NotNil(t, got.Preferences.MigrateToPackage, "re-enabled status lost preference: %s", w.Body)
	require.True(t, *got.Preferences.MigrateToPackage, "re-enabled status lost preference: %s", w.Body)
}

func TestPackageDefaultRealManagerHTTPDispatch(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	require.NoError(t, os.MkdirAll(share, 0700))
	metadata := filepath.Join(share, "release")
	require.NoError(t, os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(share, "package-owner"), []byte("keenproxy\n"), 0600))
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
	require.Equal(t, 200, w.Code, "GET real manager updates: %s", w.Body)
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &status))
	require.True(t, status.Available, "GET real manager status = %+v", status)
	require.True(t, status.PackageManaged, "GET real manager status = %+v", status)
	require.False(t, status.Demo, "GET real manager status = %+v", status)
	require.NotContains(t, string(status.Preferences), "migrate_to_package", "managed status advertised inapplicable migration preference: %s", status.Preferences)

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
			require.Equal(t, tc.wantStatus, w.Code, "POST install %s: %s", tc.body, w.Body)
			require.Contains(t, w.Body.String(), tc.wantMessage, "POST install %s", tc.body)
		})
	}

	// Managed installs still save routine schedule settings but reject migration preferences.
	w = do(t, h, "PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:30"}`, "secret", lan)
	require.Equal(t, 200, w.Code, "managed schedule save: %s", w.Body)
	marker := filepath.Join(share, "raw-only")
	_, err := os.Stat(marker)
	require.ErrorIs(t, err, os.ErrNotExist, "managed fixture created raw-only marker")
	// GET preferences round-trip through PUT because the inapplicable migration field is omitted.
	w = do(t, h, "GET", "/api/updates", "", "secret", lan)
	require.Equal(t, 200, w.Code, "GET managed preferences: %s", w.Body)
	var roundTrip struct {
		Preferences json.RawMessage `json:"prefs"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &roundTrip))
	require.NotContains(t, string(roundTrip.Preferences), "migrate_to_package", "managed GET preferences = %s", roundTrip.Preferences)
	require.Contains(t, string(roundTrip.Preferences), `"enabled":true`, "managed GET preferences = %s", roundTrip.Preferences)
	require.Contains(t, string(roundTrip.Preferences), `"time":"04:30"`, "managed GET preferences = %s", roundTrip.Preferences)
	w = do(t, h, "PUT", "/api/updates/preferences", string(roundTrip.Preferences), "secret", lan)
	require.Equal(t, 200, w.Code, "managed GET preferences round-trip: %s", w.Body)
	_, err = os.Stat(marker)
	require.ErrorIs(t, err, os.ErrNotExist, "managed round-trip created raw-only marker")
	for _, tc := range []struct {
		name, body string
	}{
		{"true", `{"enabled":false,"time":"05:15","migrate_to_package":true}`},
		{"false", `{"enabled":false,"time":"05:15","migrate_to_package":false}`},
	} {
		t.Run("managed_rejects_migration_preference_"+tc.name, func(t *testing.T) {
			w := do(t, h, "PUT", "/api/updates/preferences", tc.body, "secret", lan)
			require.Equal(t, 409, w.Code, "managed migration preference: %s", w.Body)
			require.Contains(t, w.Body.String(), "package-managed", "managed migration preference")
			_, err := os.Stat(marker)
			require.ErrorIs(t, err, os.ErrNotExist, "rejected migration preference changed marker")
			w = do(t, h, "GET", "/api/updates", "", "secret", lan)
			require.Equal(t, 200, w.Code, "GET updates: %s", w.Body)
			var got struct {
				Preferences struct {
					Enabled          bool   `json:"enabled"`
					Time             string `json:"time"`
					MigrateToPackage *bool  `json:"migrate_to_package"`
				} `json:"prefs"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
			require.True(t, got.Preferences.Enabled, "rejected migration preference changed schedule: %+v", got.Preferences)
			require.Equal(t, "04:30", got.Preferences.Time, "rejected migration preference changed schedule: %+v", got.Preferences)
			require.Nil(t, got.Preferences.MigrateToPackage, "rejected migration preference exposed managed migration status: %+v", got.Preferences)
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
		clock := start
		s.D.(*demo.Demo).SetUpdateClock(func() time.Time { return clock })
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
		require.NoError(t, json.Unmarshal([]byte(body), &got), "decode demo status: %s", body)
		return got
	}
	get := func(t *testing.T, h http.Handler) demoStatus {
		t.Helper()
		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		require.Equal(t, 200, w.Code, "GET demo updates: %s", w.Body)
		return decode(t, w.Body.String())
	}
	request := func(t *testing.T, h http.Handler, method, path, body string, want int) demoStatus {
		t.Helper()
		w := do(t, h, method, path, body, "secret", lan)
		require.Equal(t, want, w.Code, "%s %s %s: %s", method, path, body, w.Body)
		if want >= 400 {
			return demoStatus{}
		}
		return decode(t, w.Body.String())
	}
	rollbackAndTick := func(t *testing.T, h http.Handler, clock *time.Time) demoStatus {
		t.Helper()
		initial := get(t, h)
		require.Equal(t, "v1.2.3", initial.Current, "initial demo status = %+v", initial)
		require.Equal(t, "v1.2.2", initial.Previous, "initial demo status = %+v", initial)
		require.Nil(t, initial.CheckedAt, "initial demo status = %+v", initial)
		require.Empty(t, initial.Latest, "initial demo status = %+v", initial)
		request(t, h, "POST", "/api/updates/install",
			`{"target":"v1.2.2","rollback":true}`, 202)
		*clock = clock.Add(3 * time.Second)
		rolled := get(t, h)
		require.Equal(t, "v1.2.2", rolled.Current, "rolled-back unchecked demo status = %+v", rolled)
		require.False(t, rolled.PackageManaged, "rolled-back unchecked demo status = %+v", rolled)
		require.Empty(t, rolled.Latest, "rolled-back unchecked demo status = %+v", rolled)
		require.Nil(t, rolled.CheckedAt, "rolled-back unchecked demo status = %+v", rolled)
		require.NotNil(t, rolled.Job, "rolled-back unchecked demo status = %+v", rolled)
		require.Equal(t, "success", rolled.Job.State, "rolled-back unchecked demo status = %+v", rolled)
		return initial
	}

	t.Run("unchecked_and_running_guards", func(t *testing.T) {
		s, clock := newClockedDemoHTTP(t, time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC))
		h := s.Handler()
		initial := get(t, h)
		require.Nil(t, initial.Job, "unexpected initial demo job")
		request(t, h, "POST", "/api/updates/install",
			`{"target":"v1.2.2","rollback":true}`, 202)
		running := get(t, h)
		require.NotNil(t, running.Job, "rollback did not enter running state: %+v", running)
		require.Equal(t, "running", running.Job.State, "rollback did not enter running state: %+v", running)
		require.Equal(t, initial.Current, running.Current, "rollback did not enter running state: %+v", running)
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
		require.Equal(t, "v1.2.2", rolled.Current, "rollback completion = %+v", rolled)
		require.False(t, rolled.PackageManaged, "rollback completion = %+v", rolled)
		require.Empty(t, rolled.Latest, "rollback completion = %+v", rolled)
		require.Nil(t, rolled.CheckedAt, "rollback completion = %+v", rolled)
		require.NotNil(t, rolled.Job, "rollback completion = %+v", rolled)
		require.Equal(t, "success", rolled.Job.State, "rollback completion = %+v", rolled)
		// Without a completed release check, forward installs of every choice are rejected.
		for _, body := range []string{
			`{"target":"v1.2.3"}`,
			`{"target":"v1.2.3","migrate_to_package":false}`,
			`{"target":"v1.2.3","migrate_to_package":true}`,
		} {
			request(t, h, "POST", "/api/updates/install", body, 409)
		}
		after := get(t, h)
		require.Equal(t, "v1.2.2", after.Current, "rejected unchecked installs changed demo state: %+v", after)
		require.NotNil(t, after.Job, "rejected unchecked installs changed demo state: %+v", after)
		require.Equal(t, "success", after.Job.State, "rejected unchecked installs changed demo state: %+v", after)
		checked := request(t, h, "POST", "/api/updates/check", `{}`, 200)
		require.NotNil(t, checked.CheckedAt, "demo check did not offer release: %+v", checked)
		require.Equal(t, "v1.2.3", checked.Latest, "demo check did not offer release: %+v", checked)
		require.True(t, checked.PackageMigrationAvailable, "demo check did not offer release: %+v", checked)
	})

	t.Run("scheduled_default_migration_without_panel", func(t *testing.T) {
		s, clock := newClockedDemoHTTP(t, time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC))
		h := s.Handler()
		initial := rollbackAndTick(t, h, clock)
		saved := request(t, h, "PUT", "/api/updates/preferences",
			`{"enabled":true,"time":"04:02"}`, 200)
		require.True(t, saved.Preferences.Enabled, "saved schedule did not preserve default migration: %+v", saved.Preferences)
		require.Equal(t, "04:02", saved.Preferences.Time, "saved schedule did not preserve default migration: %+v", saved.Preferences)
		require.NotNil(t, saved.Preferences.MigrateToPackage, "saved schedule did not preserve default migration: %+v", saved.Preferences)
		require.True(t, *saved.Preferences.MigrateToPackage, "saved schedule did not preserve default migration: %+v", saved.Preferences)
		*clock = time.Date(2026, 12, 18, 4, 2, 0, 0, time.UTC)
		scheduled := get(t, h)
		require.True(t, scheduled.PackageTransactionPending, "scheduled default did not start migration: %+v", scheduled)
		require.False(t, scheduled.Available, "scheduled default did not start migration: %+v", scheduled)
		require.False(t, scheduled.PackageManaged, "scheduled default did not start migration: %+v", scheduled)
		require.Empty(t, scheduled.Previous, "scheduled default did not start migration: %+v", scheduled)
		require.NotNil(t, scheduled.CheckedAt, "scheduled default did not start migration: %+v", scheduled)
		require.Equal(t, initial.Current, scheduled.Latest, "scheduled default did not start migration: %+v", scheduled)
		require.NotNil(t, scheduled.Job, "scheduled default did not start migration: %+v", scheduled)
		require.Equal(t, "running", scheduled.Job.State, "scheduled default did not start migration: %+v", scheduled)
		require.Equal(t, initial.Current, scheduled.Job.Target, "scheduled default did not start migration: %+v", scheduled)
		request(t, h, "PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:03"}`, 409)
		request(t, h, "POST", "/api/updates/install", `{"target":"v1.2.3"}`, 409)
		*clock = clock.Add(3 * time.Second)
		managed := get(t, h)
		require.True(t, managed.PackageManaged, "scheduled migration completion = %+v", managed)
		require.True(t, managed.Available, "scheduled migration completion = %+v", managed)
		require.False(t, managed.PackageTransactionPending, "scheduled migration completion = %+v", managed)
		require.Equal(t, initial.Current, managed.Current, "scheduled migration completion = %+v", managed)
		require.Empty(t, managed.Previous, "scheduled migration completion = %+v", managed)
		require.Empty(t, managed.Latest, "scheduled migration completion = %+v", managed)
		require.False(t, managed.PackageMigrationAvailable, "scheduled migration completion = %+v", managed)
		require.True(t, managed.Preferences.Enabled, "scheduled migration completion = %+v", managed)
		require.Equal(t, "04:02", managed.Preferences.Time, "scheduled migration completion = %+v", managed)
		require.Nil(t, managed.Preferences.MigrateToPackage, "scheduled migration completion = %+v", managed)
	})

	t.Run("scheduled_saved_opt_out_runs_raw", func(t *testing.T) {
		s, clock := newClockedDemoHTTP(t, time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC))
		h := s.Handler()
		initial := rollbackAndTick(t, h, clock)
		saved := request(t, h, "PUT", "/api/updates/preferences",
			`{"enabled":true,"time":"04:02","migrate_to_package":false}`, 200)
		require.True(t, saved.Preferences.Enabled, "saved opt-out schedule = %+v", saved.Preferences)
		require.Equal(t, "04:02", saved.Preferences.Time, "saved opt-out schedule = %+v", saved.Preferences)
		require.NotNil(t, saved.Preferences.MigrateToPackage, "saved opt-out schedule = %+v", saved.Preferences)
		require.False(t, *saved.Preferences.MigrateToPackage, "saved opt-out schedule = %+v", saved.Preferences)
		*clock = time.Date(2026, 12, 18, 4, 2, 0, 0, time.UTC)
		scheduled := get(t, h)
		require.False(t, scheduled.PackageManaged, "scheduled opt-out did not start raw update: %+v", scheduled)
		require.False(t, scheduled.PackageTransactionPending, "scheduled opt-out did not start raw update: %+v", scheduled)
		require.True(t, scheduled.Available, "scheduled opt-out did not start raw update: %+v", scheduled)
		require.NotNil(t, scheduled.Job, "scheduled opt-out did not start raw update: %+v", scheduled)
		require.Equal(t, "running", scheduled.Job.State, "scheduled opt-out did not start raw update: %+v", scheduled)
		require.Equal(t, initial.Current, scheduled.Job.Target, "scheduled opt-out did not start raw update: %+v", scheduled)
		require.NotNil(t, scheduled.Preferences.MigrateToPackage, "scheduled opt-out did not start raw update: %+v", scheduled)
		require.False(t, *scheduled.Preferences.MigrateToPackage, "scheduled opt-out did not start raw update: %+v", scheduled)
		*clock = clock.Add(3 * time.Second)
		rawDone := get(t, h)
		require.Equal(t, initial.Current, rawDone.Current, "scheduled opt-out raw completion = %+v", rawDone)
		require.False(t, rawDone.PackageManaged, "scheduled opt-out raw completion = %+v", rawDone)
		require.True(t, rawDone.Available, "scheduled opt-out raw completion = %+v", rawDone)
		require.NotNil(t, rawDone.Job, "scheduled opt-out raw completion = %+v", rawDone)
		require.Equal(t, "success", rawDone.Job.State, "scheduled opt-out raw completion = %+v", rawDone)
		require.NotNil(t, rawDone.Preferences.MigrateToPackage, "scheduled opt-out raw completion = %+v", rawDone)
		require.False(t, *rawDone.Preferences.MigrateToPackage, "scheduled opt-out raw completion = %+v", rawDone)
	})
}

func TestPackageDefaultMigrationPreferenceErrorHTTP(t *testing.T) {
	newManagerServer := func(t *testing.T, marker string, pending bool) (*Server, string) {
		t.Helper()
		root := t.TempDir()
		share := filepath.Join(root, "share/keenproxy")
		dir := filepath.Join(root, "var/lib/keenproxy/updates")
		require.NoError(t, os.MkdirAll(share, 0700))
		metadata := filepath.Join(share, "release")
		require.NoError(t, os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600))
		path := filepath.Join(share, "raw-only")
		if marker != "" {
			require.NoError(t, os.WriteFile(path, []byte(marker), 0600))
		}
		if pending {
			require.NoError(t, os.WriteFile(filepath.Join(share, "package-install-in-progress"), nil, 0600))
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
			require.Equal(t, 200, w.Code, "%s %s: %s", req.method, req.path, w.Body)
			body := w.Body.String()
			require.Contains(t, body, `"migration_preference_error":true`, "%s %s status is not a safe flag", req.method, req.path)
			require.Contains(t, body, `"available":false`, "%s %s status is not a safe flag", req.method, req.path)
			require.NotContains(t, body, marker, "%s %s status is not a safe flag", req.method, req.path)
			require.NotContains(t, body, "marker content", "%s %s status is not a safe flag", req.method, req.path)
			require.NotContains(t, body, "raw-only migration marker", "%s %s status is not a safe flag", req.method, req.path)
		}
		require.Zero(t, calls, "blocked status/check made release network requests")
		for _, req := range []struct{ method, path, body string }{
			{"PUT", "/api/updates/preferences", `{"enabled":true,"time":"04:30"}`},
			{"POST", "/api/updates/install", `{"target":"v0.5.0"}`},
		} {
			w := do(t, h, req.method, req.path, req.body, "secret", lan)
			require.Equal(t, 409, w.Code, "%s %s: %s", req.method, req.path, w.Body)
			body := w.Body.String()
			require.NotContains(t, body, marker, "%s %s leaked marker details", req.method, req.path)
			require.NotContains(t, body, "marker content", "%s %s leaked marker details", req.method, req.path)
		}
		require.Zero(t, calls, "blocked mutations made release network requests")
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
		require.Equal(t, 200, w.Code, "GET updates: %s", w.Body)
		body := w.Body.String()
		require.Contains(t, body, `"available":true`, "absent marker status")
		require.NotContains(t, body, "migration_preference_error", "absent marker status")
		require.NotContains(t, body, marker, "absent marker status")
		require.Zero(t, calls, "GET status made release network requests")
		w = do(t, h, "POST", "/api/updates/check", `{}`, "secret", lan)
		require.Equal(t, 200, w.Code, "POST check: %s", w.Body)
		body = w.Body.String()
		require.Contains(t, body, `"latest":"v0.5.0"`, "absent marker check status")
		require.NotContains(t, body, "migration_preference_error", "absent marker check status")
		require.NotContains(t, body, marker, "absent marker check status")
		require.Equal(t, 1, calls, "normal check release network requests")
	})

	t.Run("transaction_precedence_keeps_safe_flag", func(t *testing.T) {
		var calls int
		useTransport(t, &calls, "", true)
		s, marker := newManagerServer(t, "0\n", true)
		h := s.Handler()
		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		require.Equal(t, 200, w.Code, "GET updates: %s", w.Body)
		body := w.Body.String()
		require.Contains(t, body, `"package_transaction_pending":true`, "transaction precedence status")
		require.Contains(t, body, `"migration_preference_error":true`, "transaction precedence status")
		require.Contains(t, body, `"available":false`, "transaction precedence status")
		require.NotContains(t, body, marker, "transaction precedence status")
		require.NotContains(t, body, "marker content", "transaction precedence status")
		require.Zero(t, calls, "transaction-blocked status made release network requests")
	})
}

func TestPackageDefaultInvalidMarkerHTTP(t *testing.T) {
	root := t.TempDir()
	share := filepath.Join(root, "share/keenproxy")
	dir := filepath.Join(root, "var/lib/keenproxy/updates")
	require.NoError(t, os.MkdirAll(share, 0700))
	metadata := filepath.Join(share, "release")
	require.NoError(t, os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600))
	marker := filepath.Join(share, "raw-only")
	require.NoError(t, os.WriteFile(marker, []byte("0\n"), 0600))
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
		require.Equal(t, req.want, w.Code, "%s %s: %s", req.method, req.path, w.Body)
		if req.want != 409 {
			continue
		}
		body := w.Body.String()
		require.Contains(t, body, "raw-only migration marker", "%s %s error is not distinct and safe", req.method, req.path)
		require.Contains(t, body, "repair or remove", "%s %s error is not distinct and safe", req.method, req.path)
		require.NotContains(t, body, "managed installation", "%s %s error is not distinct and safe", req.method, req.path)
		require.NotContains(t, body, marker, "%s %s error is not distinct and safe", req.method, req.path)
		require.NotContains(t, body, "marker content", "%s %s error is not distinct and safe", req.method, req.path)
	}
	require.Equal(t, 1, strings.Count(logs.String(), `"level":"WARN"`), "marker warnings: %s", logs.String())
	require.Contains(t, logs.String(), marker, "local warning lacks path")
	require.Contains(t, logs.String(), "marker content", "local warning lacks cause")

	require.NoError(t, os.Remove(marker))
	w := do(t, h, "PUT", "/api/updates/preferences", `{"enabled":false,"time":"04:00"}`, "secret", lan)
	require.Equal(t, 200, w.Code, "PUT after marker recovery: %s", w.Body)
}

func TestPackageDefaultDemoUpdatesHTTP(t *testing.T) {
	oldVersion := releaseVersion
	releaseVersion = "v1.2.3"
	t.Cleanup(func() { releaseVersion = oldVersion })
	s, _ := newDemoHTTP()
	clock := time.Date(2026, 12, 18, 4, 0, 0, 0, time.UTC)
	s.D.(*demo.Demo).SetUpdateClock(func() time.Time { return clock })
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
		require.NoError(t, json.Unmarshal([]byte(body), &got), "decode demo status: %s", body)
		return got
	}
	get := func(t *testing.T) statusJSON {
		t.Helper()
		w := do(t, h, "GET", "/api/updates", "", "secret", lan)
		require.Equal(t, 200, w.Code, "GET demo updates: %s", w.Body)
		return decode(t, w.Body.String())
	}

	initial := get(t)
	require.True(t, initial.Available, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.True(t, initial.Demo, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.False(t, initial.PackageManaged, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.False(t, initial.PackageMigrationAvailable, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.False(t, initial.PackageTransactionPending, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.Equal(t, "v1.2.3", initial.Current, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.Equal(t, "v1.2.2", initial.Previous, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.Empty(t, initial.Latest, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.False(t, initial.Preferences.Enabled, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.Equal(t, "04:00", initial.Preferences.Time, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.NotNil(t, initial.Preferences.MigrateToPackage, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.True(t, *initial.Preferences.MigrateToPackage, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	require.Nil(t, initial.Job, "initial Go demo did not mirror static demo raw+rollback: %+v", initial)
	build := func(t *testing.T) (string, string) {
		t.Helper()
		w := do(t, h, "GET", "/api/status", "", "secret", lan)
		require.Equal(t, 200, w.Code, "GET demo status: %s", w.Body)
		var got struct {
			Build struct {
				Version, Revision, Variant, Arch string
			} `json:"build"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		require.Equal(t, "lite", got.Build.Variant, "demo build identity = %+v", got.Build)
		require.Equal(t, "arm64", got.Build.Arch, "demo build identity = %+v", got.Build)
		return got.Build.Version, got.Build.Revision
	}
	version, revision := build(t)
	require.Equal(t, "v1.2.3", version, "initial demo build")
	require.Equal(t, "sim123", revision, "initial demo build")
	w := do(t, h, "POST", "/api/updates/check", `{}`, "secret", lan)
	require.Equal(t, 200, w.Code, "demo check: %s", w.Body)

	save := func(t *testing.T, body string) statusJSON {
		t.Helper()
		w := do(t, h, "PUT", "/api/updates/preferences", body, "secret", lan)
		require.Equal(t, 200, w.Code, "demo save: %s", w.Body)
		return decode(t, w.Body.String())
	}
	savedOptOut := save(t, `{"enabled":false,"time":"04:00","migrate_to_package":false}`)
	require.NotNil(t, savedOptOut.Preferences.MigrateToPackage, "demo opt-out not saved: %+v", savedOptOut)
	require.False(t, *savedOptOut.Preferences.MigrateToPackage, "demo opt-out not saved: %+v", savedOptOut)
	savedSchedule := save(t, `{"enabled":false,"time":"04:00"}`)
	require.NotNil(t, savedSchedule.Preferences.MigrateToPackage, "demo schedule save lost opt-out: %+v", savedSchedule)
	require.False(t, *savedSchedule.Preferences.MigrateToPackage, "demo schedule save lost opt-out: %+v", savedSchedule)

	install := func(t *testing.T, body string) statusJSON {
		t.Helper()
		w := do(t, h, "POST", "/api/updates/install", body, "secret", lan)
		require.Equal(t, 202, w.Code, "demo install: %s", w.Body)
		return decode(t, w.Body.String())
	}
	// Rollback runs raw and remains managed=false after completion.
	pending := install(t, `{"target":"v1.2.2","rollback":true}`)
	require.NotNil(t, pending.Job, "demo rollback did not start raw: %+v", pending)
	require.Equal(t, "running", pending.Job.State, "demo rollback did not start raw: %+v", pending)
	require.False(t, pending.PackageManaged, "demo rollback did not start raw: %+v", pending)
	clock = clock.Add(3 * time.Second)
	rolledBack := get(t)
	require.Equal(t, "v1.2.2", rolledBack.Current, "demo rollback completion: %+v", rolledBack)
	require.Equal(t, "v1.2.3", rolledBack.Previous, "demo rollback completion: %+v", rolledBack)
	require.False(t, rolledBack.PackageManaged, "demo rollback completion: %+v", rolledBack)
	require.True(t, rolledBack.PackageMigrationAvailable, "demo rollback completion: %+v", rolledBack)
	require.Equal(t, "v1.2.3", rolledBack.Latest, "demo rollback completion: %+v", rolledBack)
	version, revision = build(t)
	require.Equal(t, "v1.2.2", version, "rolled-back demo build")
	require.Equal(t, "sim122", revision, "rolled-back demo build")
	// Omitted migration follows saved false and keeps the installation raw.
	rawUpdate := install(t, `{"target":"v1.2.3"}`)
	require.False(t, rawUpdate.PackageTransactionPending, "demo raw update used migration: %+v", rawUpdate)
	require.True(t, rawUpdate.Available, "demo raw update used migration: %+v", rawUpdate)
	clock = clock.Add(3 * time.Second)
	rawDone := get(t)
	require.Equal(t, "v1.2.3", rawDone.Current, "demo raw update completion: %+v", rawDone)
	require.False(t, rawDone.PackageManaged, "demo raw update completion: %+v", rawDone)
	require.NotNil(t, rawDone.Preferences.MigrateToPackage, "demo raw update completion: %+v", rawDone)
	require.False(t, *rawDone.Preferences.MigrateToPackage, "demo raw update completion: %+v", rawDone)
	// Roll back again, re-enable migration, and migrate explicitly.
	install(t, `{"target":"v1.2.2","rollback":true}`)
	clock = clock.Add(3 * time.Second)
	save(t, `{"enabled":false,"time":"04:00","migrate_to_package":true}`)
	migrating := install(t, `{"target":"v1.2.3","migrate_to_package":true}`)
	require.True(t, migrating.PackageTransactionPending, "demo migration did not enter pending state: %+v", migrating)
	require.False(t, migrating.Available, "demo migration did not enter pending state: %+v", migrating)
	require.False(t, migrating.PackageManaged, "demo migration did not enter pending state: %+v", migrating)
	require.Empty(t, migrating.Previous, "demo migration did not enter pending state: %+v", migrating)
	require.NotNil(t, migrating.Job, "demo migration did not enter pending state: %+v", migrating)
	require.Equal(t, "running", migrating.Job.State, "demo migration did not enter pending state: %+v", migrating)
	clock = clock.Add(3 * time.Second)
	managed := get(t)
	require.True(t, managed.PackageManaged, "demo migration completion: %+v", managed)
	require.True(t, managed.Available, "demo migration completion: %+v", managed)
	require.Empty(t, managed.Previous, "demo migration completion: %+v", managed)
	require.Empty(t, managed.Latest, "demo migration completion: %+v", managed)
	require.False(t, managed.PackageMigrationAvailable, "demo migration completion: %+v", managed)
	require.False(t, managed.PackageTransactionPending, "demo migration completion: %+v", managed)
	w = do(t, h, "PUT", "/api/updates/preferences",
		`{"enabled":false,"time":"04:00","migrate_to_package":false}`, "secret", lan)
	require.Equal(t, 409, w.Code, "demo package-managed migration preference: %s", w.Body)
	w = do(t, h, "POST", "/api/updates/install",
		`{"target":"v1.2.2","rollback":true}`, "secret", lan)
	require.Equal(t, 409, w.Code, "demo package-managed rollback: %s", w.Body)
	got := save(t, `{"enabled":false,"time":"04:00"}`)
	require.Nil(t, got.Preferences.MigrateToPackage, "demo package-managed schedule save exposed migration preference: %+v", got)
}

func TestUpdateLogHTTP(t *testing.T) {
	t.Run("auth and non-demo unavailable response", func(t *testing.T) {
		s, d := newServer()
		d.cfg.API.NoTokenFrom = []string{"192.168.7.0/24"}
		h := s.Handler()
		const untrusted = "192.168.8.10:5000"

		// Untrusted client without token gets 401.
		w := do(t, h, "GET", "/api/updates/log", "", "", untrusted)
		require.Equal(t, http.StatusUnauthorized, w.Code, "untrusted without token: %s", w.Body)

		// Trusted LAN client without token gets 200 with unavailable JSON and Cache-Control: no-store.
		w = do(t, h, "GET", "/api/updates/log", "", "", lan)
		require.Equal(t, http.StatusOK, w.Code, "trusted without token: %s", w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		require.JSONEq(t, `{"available":false,"content":""}`, w.Body.String())

		// Untrusted client with valid token gets 200.
		w = do(t, h, "GET", "/api/updates/log", "", "secret", untrusted)
		require.Equal(t, http.StatusOK, w.Code, "untrusted with token: %s", w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		var got update.InstallerLog
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		require.False(t, got.Available)
		require.Empty(t, got.Content)
		require.False(t, got.Truncated)
	})

	t.Run("demo mode before during and after install", func(t *testing.T) {
		prev := releaseVersion
		releaseVersion = "v1.2.3"
		t.Cleanup(func() { releaseVersion = prev })

		s, _ := newDemoHTTP()
		clock := time.Date(2026, 11, 7, 3, 55, 0, 0, time.UTC)
		s.D.(*demo.Demo).SetUpdateClock(func() time.Time { return clock })
		h := s.Handler()

		getLog := func(t *testing.T) update.InstallerLog {
			t.Helper()
			w := do(t, h, "GET", "/api/updates/log", "", "secret", lan)
			require.Equal(t, http.StatusOK, w.Code, "GET /api/updates/log: %s", w.Body)
			require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
			var out update.InstallerLog
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &out))
			return out
		}

		before := getLog(t)
		require.False(t, before.Available)
		require.Empty(t, before.Content)

		w := do(t, h, "POST", "/api/updates/install", `{"target":"v1.2.2","rollback":true}`, "secret", lan)
		require.Equal(t, http.StatusAccepted, w.Code, "start demo rollback: %s", w.Body)

		running := getLog(t)
		require.True(t, running.Available)
		require.Contains(t, running.Content, "v1.2.2")
		require.Contains(t, running.Content, "applying update")

		clock = clock.Add(3 * time.Second)
		done := getLog(t)
		require.True(t, done.Available)
		require.Contains(t, done.Content, "v1.2.2")
		require.Contains(t, done.Content, "update complete")
	})

	t.Run("redactLogText masks panel token daemon secrets and private feed URLs", func(t *testing.T) {
		s, d := newServer()
		s.Token = "panel-secret-token"
		d.cfg.Connections = []model.Connection{{
			Outbound: map[string]any{"password": "outbound-secret-password"},
		}}
		const publicURL = "https://github.com/ordo-systems/keen-proxy/releases/download/v1.2.1/SHA256SUMS"
		raw := "token=panel-secret-token password=outbound-secret-password\n" +
			"Downloading https://user:secretpass@private.feed.example/secret-path/Packages.gz?token=xyz\n" +
			"Downloading https://user(1):p'ass@private.feed.example/secret/Packages.gz\n" +
			"Downloading https://[2001:db8::1]:8443/Packages.gz?token=ipv6secret\n" +
			"Downloading https://cdn.example/feed/Packages.gz?auth=abc123\n" +
			"Downloading (" + publicURL + ")\n"
		got := s.redactLogText(raw)
		for _, secret := range []string{
			"panel-secret-token",
			"outbound-secret-password",
			"user(1)",
			"p'ass",
			"user",
			"secretpass",
			"private.feed.example",
			"secret-path",
			"secret/Packages.gz",
			"xyz",
			"ipv6secret",
			"abc123",
		} {
			require.NotContains(t, got, secret)
		}
		require.Contains(t, got, "https://•••\n")
		require.Contains(t, got, "https://[2001:db8::1]:8443/Packages.gz?•••\n")
		require.Contains(t, got, "https://cdn.example/feed/Packages.gz?•••\n")
		require.Contains(t, got, "("+publicURL+")\n")
	})
}
