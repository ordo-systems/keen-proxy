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
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type releaseTransport func(*http.Request) (*http.Response, error)

func (f releaseTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReleaseDebugPrivacy(t *testing.T) {
	m := fixtureManager(t)
	m.platform = "openwrt"
	var logs bytes.Buffer
	m.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	m.client = &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
			// A malformed redirect can include a signed query in the client error.
			return &http.Response{StatusCode: http.StatusFound, Body: http.NoBody,
				Header: http.Header{"Location": {"https://example.org/%zz?signature=private-marker"}}}, nil
		}),
	}
	m.Check(t.Context(), true)
	require.Contains(t, logs.String(), "release check failed", "unexpected release diagnostics")
	require.Contains(t, logs.String(), "previous release is not a native rollback target", "unexpected release diagnostics")
	require.NotContains(t, logs.String(), "private-marker", "unexpected release diagnostics")
}

func fixtureManager(t *testing.T) *Manager {
	t.Helper()
	dir := t.TempDir()
	metadata := filepath.Join(dir, "release")
	require.NoError(t, os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600))
	return &Manager{metadata: metadata, dir: dir, log: slog.Default(), arch: "arm64"}
}

func writeRawOptOutFixture(t *testing.T, m *Manager) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(filepath.Dir(m.metadata), "raw-only"), []byte("1\n"), 0600))
}

func samePreferenceValues(got, want Preferences) bool {
	if got.Enabled != want.Enabled || got.Time != want.Time {
		return false
	}
	if got.MigrateToPackage == nil || want.MigrateToPackage == nil {
		return got.MigrateToPackage == nil && want.MigrateToPackage == nil
	}
	return *got.MigrateToPackage == *want.MigrateToPackage
}

func TestPackageOwnershipBlocksReleaseOperations(t *testing.T) {
	for _, tc := range []struct {
		name, marker, contents string
		managed                bool
		blocked                error
	}{
		{"full", "package-owner", "keenproxy\n", true, nil},
		{"lite", "package-owner", "keenproxy-lite\n", true, nil},
		{"unknown owner", "package-owner", "unexpected\n", false, ErrUnavailable},
		{"handoff in progress", "migration-in-progress", "", false, ErrBusy},
		{"fresh install in progress", "package-install-in-progress", "", false, ErrBusy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fixtureManager(t)
			body := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "S99keenproxy", "install.sh", "SHA256SUMS")
			m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			m.Check(context.Background(), true)
			got := m.Status()
			require.Equal(t, "v0.5.0", got.Latest, "release targets were unavailable before the marker: %+v", got)
			require.Equal(t, "v0.3.0", got.Previous, "release targets were unavailable before the marker: %+v", got)
			m.checked = time.Time{}
			m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
				if tc.blocked == nil {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				require.FailNow(t, "blocked ownership opened a release check")
				return nil, nil
			})}
			m.start = func(installState, releaseIdentity) error {
				require.FailNow(t, "ownership accepted a raw bootstrap worker")
				return nil
			}
			now := time.Date(2026, 11, 7, 4, 30, 0, 0, time.Local)
			prefs := Preferences{Enabled: true, Time: "04:30"}
			require.NoError(t, m.SetPreferences(prefs))
			require.NoError(t, os.WriteFile(filepath.Join(m.dir, tc.marker), []byte(tc.contents), 0600))
			m.Check(context.Background(), true)
			got = m.Status()
			if tc.blocked != nil {
				require.False(t, got.Available, "blocked ownership still offered updates: %+v", got)
				require.Empty(t, got.Previous, "blocked ownership still offered updates: %+v", got)
				require.Empty(t, got.Latest, "blocked ownership still offered updates: %+v", got)
				require.False(t, got.Preferences.Enabled, "blocked ownership still offered updates: %+v", got)
				require.Equal(t, "v0.4.0", got.Current, "blocked ownership still offered updates: %+v", got)
				require.ErrorIs(t, m.SetPreferences(Preferences{Time: "08:00"}), tc.blocked, "schedule change")
				for _, rollback := range []bool{false, true} {
					target := "v0.5.0"
					if rollback {
						target = "v0.3.0"
					}
					require.ErrorIs(t, m.Start(target, rollback), tc.blocked, "blocked release %s", target)
				}
				require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), tc.blocked, "blocked migration")
				require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "scheduler requested a retry despite the marker")
				saved, err := m.settings()
				require.NoError(t, err, "blocked operations modified scheduling state")
				require.True(t, samePreferenceValues(saved.Preferences, prefs), "blocked operations modified scheduling state: %+v", saved)
				require.Empty(t, saved.AttemptDate, "blocked operations modified scheduling state: %+v", saved)
				return
			}
			require.True(t, got.Available, "package-owned status is wrong: %+v", got)
			require.True(t, got.PackageManaged, "package-owned status is wrong: %+v", got)
			require.Empty(t, got.Previous, "package-owned status is wrong: %+v", got)
			require.Empty(t, got.Latest, "package-owned status is wrong: %+v", got)
			require.False(t, got.PackageMigrationAvailable, "package-owned status is wrong: %+v", got)
			require.Equal(t, "v0.4.0", got.Current, "package-owned status is wrong: %+v", got)
			status, err := json.Marshal(got)
			require.NoError(t, err)
			require.Contains(t, string(status), `"package_managed":true`, "incorrect package ownership status")
			require.NotContains(t, string(status), `"package_migration_available"`, "incorrect package ownership status")
			require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "08:00"}), "schedule change on package-managed install failed")
			require.ErrorIs(t, m.Start("v0.3.0", true), ErrTarget, "package-managed rollback")
			require.ErrorIs(t, m.Start("v0.5.0", false), ErrTarget, "package update without compatible assets")
			require.ErrorIs(t, m.MigrateToPackage("v0.5.0"), ErrMigrationUnavailable, "package-managed migration")
		})
	}
}

func TestLargeReleaseEnumeratesMigrationAssets(t *testing.T) {
	const root = "https://github.com/ordo-systems/keen-proxy/releases/download/v0.5.0/"
	var assets []map[string]any
	addAsset := func(name, state string) {
		id := 411203123 + len(assets)
		assets = append(assets, map[string]any{
			"id": id, "name": name, "state": state, "label": "", "size": 23611294,
			"node_id": "RA_kwDOQl6JRs4IFsjF", "content_type": "application/octet-stream",
			"browser_download_url": root + name,
			"url":                  fmt.Sprintf("https://api.github.com/repos/ordo-systems/keen-proxy/releases/assets/%d", id),
			"created_at":           "2026-12-14T11:03:04Z", "updated_at": "2026-12-14T11:03:08Z",
			"digest": "sha256:" + strings.Repeat("a", 64),
			"uploader": map[string]any{
				"login": "github-actions[bot]", "id": 41898282, "node_id": "MDM6Qm90NDE4OTgyODI=",
				"type": "Bot", "site_admin": false,
				"avatar_url": "https://avatars.githubusercontent.com/in/15368?v=4",
				"html_url":   "https://github.com/apps/github-actions",
				"url":        "https://api.github.com/users/github-actions%5Bbot%5D",
			},
		})
	}
	for i := range 40 {
		arch := fmt.Sprintf("synthetic_target_%02d", i)
		addAsset("keenproxy-0.5.0-r1-"+arch+".apk", "uploaded")
		addAsset("keenproxy-lite-0.5.0-r1-"+arch+".apk", "uploaded")
		addAsset("packages-"+arch+".adb", "uploaded")
		addAsset("keenproxy_0.5.0-1_"+arch+".ipk", "uploaded")
	}
	for _, name := range []string{"keenproxy-linux-arm64", "SHA256SUMS", "S99keenproxy", "install.sh", "package-install.sh"} {
		addAsset(name, "uploaded")
	}
	addAsset("keenproxy.pem", "starter")
	for _, uploaded := range []bool{false, true} {
		if uploaded {
			assets[len(assets)-1]["state"] = "uploaded"
		}
		body, err := json.Marshal(map[string]any{"tag_name": "v0.5.0", "name": "KeenProxy v0.5.0", "assets": assets})
		require.NoError(t, err)
		t.Logf("%d assets, %d bytes, signing asset uploaded=%t", len(assets), len(body), uploaded)
		release, err := decodeRelease(bytes.NewReader(body), "full", "arm64", "entware")
		require.NoError(t, err, "could not enumerate checked release and package assets")
		require.Equal(t, "v0.5.0", release.tag, "could not enumerate checked release and package assets")
		require.Equal(t, uploaded, release.offersPackage("keenproxy.pem"), "could not enumerate checked release and package assets")
	}
}

func TestScheduledInstallRefreshesReleaseAndPersistsAttempt(t *testing.T) {
	m := fixtureManager(t)
	writeRawOptOutFixture(t, m)
	now := time.Date(2026, 11, 7, 4, 30, 0, 0, time.Local)
	var checks, starts int
	m.client = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		checks++
		require.Equal(t, latestReleaseURL, r.URL.String(), "unexpected release source")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
			`{"tag_name":"v0.5.0","assets":[{"name":"keenproxy-linux-arm64","state":"uploaded"},` +
				`{"name":"S99keenproxy","state":"uploaded"},{"name":"install.sh","state":"uploaded"},{"name":"SHA256SUMS","state":"uploaded"}]}`))}, nil
	})}
	m.start = func(current installState, target releaseIdentity) error {
		starts++
		require.Equal(t, "v0.4.0", current.Current, "unexpected scheduled transition: %+v to %+v", current, target)
		require.Equal(t, releaseIdentity{tag: "v0.5.0", variant: "full"}, target, "unexpected scheduled transition: %+v to %+v", current, target)
		return nil
	}
	p := m.Status().Preferences
	require.False(t, p.Enabled, "unsafe defaults: %+v", p)
	require.Equal(t, defaultTime, p.Time, "unsafe defaults: %+v", p)
	require.ErrorIs(t, m.SetPreferences(Preferences{Enabled: true, Time: "4:30"}), ErrPreferences, "accepted invalid time")
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
	for _, at := range []time.Time{now.Add(-time.Minute), now, now.Add(30 * time.Second)} {
		m.scheduled(context.Background(), func() time.Time { return at })
	}
	require.Equal(t, 1, checks, "checks=%d starts=%d, want one each", checks, starts)
	require.Equal(t, 1, starts, "checks=%d starts=%d, want one each", checks, starts)
	status := m.Status()
	require.True(t, status.Available, "wrong availability: %+v", status)
	require.Equal(t, "v0.5.0", status.Latest, "wrong availability: %+v", status)
	require.False(t, status.CheckFailed, "wrong availability: %+v", status)
	s, err := m.settings()
	require.NoError(t, err, "attempt was not persisted")
	require.Equal(t, now.Format(time.DateOnly), s.AttemptDate, "attempt was not persisted: %+v", s)
}

func TestScheduledInstallDoesNotStartAfterMinute(t *testing.T) {
	m := fixtureManager(t)
	writeRawOptOutFixture(t, m)
	now := time.Date(2026, 11, 7, 4, 30, 55, 0, time.Local)
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
	m.client = &http.Client{Transport: releaseTransport(func(_ *http.Request) (*http.Response, error) {
		now = now.Add(10 * time.Second)
		body := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "SHA256SUMS", "S99keenproxy", "install.sh")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	m.start = func(installState, releaseIdentity) error {
		require.FailNow(t, "launch after the scheduled minute")
		return nil
	}
	require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "requested a retry outside the scheduled minute")
	s, err := m.settings()
	require.NoError(t, err, "skipped attempt was persisted")
	require.Empty(t, s.AttemptDate, "skipped attempt was persisted: %+v", s)
}

func TestScheduledInstallWarnsWhenBusyRecoveryFails(t *testing.T) {
	m := fixtureManager(t)
	writeRawOptOutFixture(t, m)
	var logs bytes.Buffer
	m.log = slog.New(slog.NewTextHandler(&logs, nil))
	now := time.Date(2026, 11, 7, 4, 30, 0, 0, time.Local)
	require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}))
	m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
		body := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "SHA256SUMS", "S99keenproxy", "install.sh")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	originalSync := syncFile
	t.Cleanup(func() { syncFile = originalSync })
	const restoreFailure = "synthetic restore failure"
	m.start = func(installState, releaseIdentity) error {
		// Let the initial attempt persist, then fail only the restoration.
		syncFile = func(*os.File) error { return errors.New(restoreFailure) }
		return ErrBusy
	}

	assert.False(t, m.scheduled(t.Context(), func() time.Time { return now }), "requested a retry despite failure to restore the previous attempt state")
	s, err := m.settings()
	if assert.NoError(t, err, "expected persisted attempt to survive failed recovery") {
		assert.Equal(t, "2026-11-07", s.AttemptDate, "expected persisted attempt to survive failed recovery: %+v", s)
	}
	found := false
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, ErrBusy.Error()) &&
			strings.Contains(line, restoreFailure) {
			found = true
			break
		}
	}
	assert.True(t, found, "expected a warning with both the busy and recovery errors; got %q", logs.String())
}

func TestRollbackDisablesAutoInstallOnlyWhenAccepted(t *testing.T) {
	m := fixtureManager(t)
	prefs := Preferences{Enabled: true, Time: "04:30"}
	require.NoError(t, m.SetPreferences(prefs))
	require.ErrorIs(t, m.Start("v0.2.0", true), ErrTarget, "accepted a stale rollback target")
	m.start = func(installState, releaseIdentity) error { return ErrBusy }
	require.ErrorIs(t, m.Start("v0.3.0", true), ErrBusy, "expected busy")
	wantPrefs := Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(true)}
	got := m.Status().Preferences
	require.True(t, samePreferenceValues(got, wantPrefs), "failed launch changed preferences: %+v", got)
	m.start = func(current installState, target releaseIdentity) error {
		require.Equal(t, "v0.4.0", current.Current, "unexpected rollback: %+v to %+v", current, target)
		require.Equal(t, releaseIdentity{tag: "v0.3.0", variant: "full"}, target, "unexpected rollback: %+v to %+v", current, target)
		return nil
	}
	require.NoError(t, m.Start("v0.3.0", true))
	require.False(t, m.Status().Preferences.Enabled, "rollback left automatic installation enabled")
}

func TestSchedulerStopsWhenServiceStops(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := &Manager{metadata: filepath.Join(t.TempDir(), "missing")}
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		require.FailNow(t, "update scheduler outlived its service")
	}
}

func TestSchedulerRetriesBusyAfterStartupCheckCrossesMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := fixtureManager(t)
		writeRawOptOutFixture(t, m)
		time.Sleep(55 * time.Second)
		dueAt := time.Now().Truncate(time.Minute).Add(time.Minute)
		require.NoError(t, m.SetPreferences(Preferences{Enabled: true, Time: dueAt.Format("15:04")}))
		m.client = &http.Client{Transport: releaseTransport(func(_ *http.Request) (*http.Response, error) {
			time.Sleep(10 * time.Second)
			body := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "SHA256SUMS", "S99keenproxy", "install.sh")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		var starts int
		m.start = func(installState, releaseIdentity) error {
			require.Equal(t, dueAt, time.Now().Truncate(time.Minute), "launch outside the scheduled minute: %v", time.Now())
			starts++
			if starts == 1 {
				return ErrBusy
			}
			cancel()
			return nil
		}
		m.Run(ctx)
		require.Equal(t, 2, starts, "want a retry in the scheduled minute")
		s, err := m.settings()
		require.NoError(t, err, "attempt was not persisted")
		require.Equal(t, dueAt.Format(time.DateOnly), s.AttemptDate, "attempt was not persisted: %+v", s)
	})
}

func TestReleaseCheckRejectsMalformedAndIncompleteResponses(t *testing.T) {
	for _, body := range []string{"{", `{"tag_name":"v0.5.0","assets":[]}`, `{"tag_name":"v0.5.0","draft":true}`} {
		_, err := decodeRelease(strings.NewReader(body), "full", "arm64", "entware")
		assert.Error(t, err, "accepted unavailable release response %q", body)
	}
}

func TestReleaseMustBeStableAndComplete(t *testing.T) {
	assets := []string{"keenproxy-linux-arm64", "install.sh", "S99keenproxy", "SHA256SUMS"}
	require.True(t, releaseReady("v0.4.0", assets, "full", "arm64", "entware"), "complete stable release was rejected")
	require.False(t, releaseReady("v0.4.0-rc.1", assets, "full", "arm64", "entware"), "pre-release accepted")
	require.False(t, releaseReady("v0.4.0", assets[:3], "full", "arm64", "entware"), "incomplete release accepted")
	require.False(t, releaseReady("v0.4.0", assets, "lite", "arm64", "entware"), "wrong variant accepted")
	require.False(t, releaseReady("v0.4.0", assets, "full", "arm64", "openwrt"), "native-incomplete release accepted")
	require.True(t, newer("v0.10.0", "v0.9.9"), "release ordering is incorrect")
	require.False(t, newer("v0.3.0", "v0.3.0"), "release ordering is incorrect")
	require.False(t, newer("v0.3.0", "v0.4.0"), "release ordering is incorrect")
	require.False(t, newer("v0.5.0-rc.1", "v0.4.0"), "an unstable version entered the update comparison")
	require.False(t, newer("v0.5.0", "v0.4.0-rc.1"), "an unstable version entered the update comparison")
}

func TestScheduleUsesLocalMinuteAndOnlyOneAttempt(t *testing.T) {
	now := time.Date(2026, 11, 7, 4, 30, 12, 0, time.FixedZone("router", 3*3600))
	prefs := Preferences{Enabled: true, Time: "04:30"}
	require.True(t, due(prefs, "", now), "schedule ignored the local minute")
	require.False(t, due(prefs, "2026-11-07", now), "schedule ignored previous attempt")
	require.False(t, due(prefs, "", now.Add(time.Minute)), "schedule ignored the local minute")
	require.False(t, due(Preferences{Time: "04:30"}, "", now), "schedule ignored disabled setting")
}

func TestParseInstallMetadata(t *testing.T) {
	state := readInstall(strings.NewReader("current v0.4.0\nprevious v0.3.0\nvariant lite\n"))
	require.Equal(t, "v0.4.0", state.Current, "unexpected install state: %+v", state)
	require.Equal(t, releaseIdentity{tag: "v0.3.0", variant: "lite"}, state.Previous, "unexpected install state: %+v", state)
	require.Equal(t, "lite", state.Variant, "unexpected install state: %+v", state)
	require.Empty(t, readInstall(strings.NewReader("current ../../unsafe\nvariant full\n")).Current, "accepted invalid installed tag")
	for _, history := range []string{
		"previous v0.3.0\nprevious_variant \n",
		"previous v0.3.0\nprevious_variant unknown\n",
		"previous v0.4.0\n",
		"previous v0.4.0\nprevious_variant full\n",
	} {
		state := readInstall(strings.NewReader("current v0.4.0\nvariant lite\n" + history))
		require.Equal(t, "v0.4.0", state.Current, "invalid or same-tag rollback identity: %+v", state)
		require.Empty(t, state.Previous.tag, "invalid or same-tag rollback identity: %+v", state)
	}
}

func TestNativeReleaseDecodeRequiresOpenWrtAsset(t *testing.T) {
	for _, arch := range []string{"amd64", "386", "armv5", "arm64", "mipsle", "mipsbe"} {
		entware := []string{"keenproxy-linux-" + arch, "install.sh", "S99keenproxy", "SHA256SUMS"}
		require.True(t, releaseReady("v0.4.0", entware, "full", arch, "entware"), "complete Entware %s release was rejected", arch)
		require.False(t, releaseReady("v0.4.0", entware, "full", arch, "openwrt"), "native %s release without keenproxy.openwrt was accepted", arch)
		native := []string{"keenproxy-linux-" + arch, "SHA256SUMS", "keenproxy.openwrt"}
		require.True(t, releaseReady("v0.4.0", native, "full", arch, "openwrt"), "complete native %s release was rejected", arch)
		require.False(t, releaseReady("v0.4.0", native, "full", arch, "entware"), "Entware accepted a %s release without S99keenproxy and install.sh", arch)
		lite := []string{"keenproxy-lite-linux-" + arch, "SHA256SUMS", "keenproxy.openwrt"}
		require.True(t, releaseReady("v0.4.0", lite, "lite", arch, "openwrt"), "native lite asset selection failed for %s", arch)
		require.False(t, releaseReady("v0.4.0", lite, "full", arch, "openwrt"), "native lite asset selection failed for %s", arch)
	}
	require.False(t, releaseReady("v0.4.0", []string{"keenproxy-linux-arm", "SHA256SUMS", "keenproxy.openwrt"}, "full", "armv5", "openwrt"), "unmapped suffix was treated as a complete release")
	require.False(t, releaseReady("v0.4.0", []string{"keenproxy-linux-mips", "SHA256SUMS", "keenproxy.openwrt"}, "full", "mipsbe", "openwrt"), "unmapped suffix was treated as a complete release")
	require.False(t, releaseReady("v0.4.0", []string{"keenproxy-linux-amd64", "SHA256SUMS", "keenproxy.openwrt", "trusttunnel"}, "full", "amd64", "debian"), "unknown platform was treated as a complete release")

	entwareBody := releaseAssetBody("v0.5.0", "keenproxy-linux-amd64", "S99keenproxy", "install.sh", "SHA256SUMS")
	release, err := decodeRelease(strings.NewReader(entwareBody), "full", "amd64", "entware")
	require.NoError(t, err, "Entware release rejected")
	require.Equal(t, "v0.5.0", release.tag, "Entware release rejected")
	_, err = decodeRelease(strings.NewReader(entwareBody), "full", "amd64", "openwrt")
	require.Error(t, err, "decoded a native release without keenproxy.openwrt")
	pending := `{"tag_name":"v0.5.0","assets":[{"name":"keenproxy-linux-amd64","state":"uploaded"},{"name":"SHA256SUMS","state":"uploaded"},{"name":"keenproxy.openwrt","state":"starter"}]}`
	_, err = decodeRelease(strings.NewReader(pending), "full", "amd64", "openwrt")
	require.Error(t, err, "pending keenproxy.openwrt asset was treated as uploaded")
	nativeBody := releaseAssetBody("v0.5.0", "keenproxy-lite-linux-mipsbe", "SHA256SUMS", "keenproxy.openwrt")
	release, err = decodeRelease(strings.NewReader(nativeBody), "lite", "mipsbe", "openwrt")
	require.NoError(t, err, "complete native release rejected")
	require.Equal(t, "v0.5.0", release.tag, "complete native release rejected")
	_, err = decodeRelease(strings.NewReader(nativeBody), "lite", "mipsbe", "entware")
	require.Error(t, err, "Entware accepted a release without S99keenproxy and install.sh")
}

func TestEntwareStatusStillAdvertisesRecordedRollback(t *testing.T) {
	m := fixtureManager(t)
	m.platform = "entware"
	require.Equal(t, "v0.3.0", m.Status().Previous, "Entware hid a recorded rollback")
}

func TestNativeRollbackNotAdvertisedWithoutProcdAsset(t *testing.T) {
	const previousTag = "v0.3.0"
	const previousURL = "https://api.github.com/repos/ordo-systems/keen-proxy/releases/tags/" + previousTag
	latest := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "SHA256SUMS", "keenproxy.openwrt")
	for _, tc := range []struct {
		name, body string
		code       int
		ready      bool
	}{
		{"no procd asset", releaseAssetBody(previousTag, "keenproxy-linux-arm64", "install.sh", "S99keenproxy", "SHA256SUMS"), http.StatusOK, false},
		{"missing release", "", http.StatusNotFound, false},
		{"complete release", releaseAssetBody(previousTag, "keenproxy-linux-arm64", "SHA256SUMS", "keenproxy.openwrt"), http.StatusOK, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := fixtureManager(t)
			m.platform = "openwrt"
			prefs := Preferences{Enabled: true, Time: "04:30"}
			require.NoError(t, m.SetPreferences(prefs))
			starts := 0
			m.start = func(_ installState, target releaseIdentity) error {
				starts++
				require.Equal(t, releaseIdentity{tag: previousTag, variant: "full"}, target, "unexpected rollback target")
				return nil
			}
			assertRejected := func() {
				t.Helper()
				require.ErrorIs(t, m.Start(previousTag, true), ErrTarget, "native rollback was not rejected")
				wantPrefs := prefs
				wantPrefs.MigrateToPackage = preferenceBool(true)
				s := m.Status()
				require.Empty(t, s.Previous, "unavailable rollback advertised or changed state: %+v, starts=%d", s, starts)
				require.True(t, samePreferenceValues(s.Preferences, wantPrefs), "unavailable rollback advertised or changed state: %+v, starts=%d", s, starts)
				require.Equal(t, 0, starts, "unavailable rollback advertised or changed state: %+v, starts=%d", s, starts)
			}
			assertRejected()
			m.client = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.String() {
				case latestReleaseURL:
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(latest))}, nil
				case previousURL:
					return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				default:
					assert.Failf(t, "unexpected release source", "%s", r.URL)
					return nil, errors.New("unexpected release source")
				}
			})}
			m.Check(context.Background(), true)
			status := m.Status()
			require.Equal(t, "v0.5.0", status.Latest, "previous release affected the latest check: %+v", status)
			require.False(t, status.CheckFailed, "previous release affected the latest check: %+v", status)
			if !tc.ready {
				assertRejected()
				return
			}
			require.Equal(t, previousTag, status.Previous, "complete native rollback was hidden: %+v", status)
			require.NoError(t, m.Start(previousTag, true))
			require.Equal(t, 1, starts, "validated rollback did not launch exactly once")
			require.False(t, m.Status().Preferences.Enabled, "validated rollback did not disable automatic updates")
		})
	}
}

func TestNativeRollbackUsesConfirmedPreviousIdentity(t *testing.T) {
	const tag, previousTag = "v0.4.0", "v0.3.0"
	m := fixtureManager(t)
	m.platform = "openwrt"
	writeMetadata := func(history string) {
		t.Helper()
		require.NoError(t, os.WriteFile(m.metadata, []byte("current "+tag+"\nprevious "+previousTag+"\nvariant full\n"+history), 0600))
	}
	writeMetadata("previous_variant lite\n")
	m.client = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		var body string
		switch r.URL.String() {
		case latestReleaseURL:
			body = releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "SHA256SUMS", "keenproxy.openwrt")
		case releaseTagURL + previousTag:
			body = releaseAssetBody(previousTag, "keenproxy-lite-linux-arm64", "SHA256SUMS", "keenproxy.openwrt")
		default:
			require.FailNowf(t, "unexpected release source", "%s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	m.Check(context.Background(), true)
	require.Equal(t, previousTag, m.Status().Previous, "previous release")
	require.ErrorIs(t, m.Start(previousTag, false), ErrTarget, "accepted rollback target as an ordinary update")
	m.start = func(current installState, target releaseIdentity) error {
		require.Equal(t, tag, current.Current, "unexpected rollback: %+v to %+v", current, target)
		require.Equal(t, "full", current.Variant, "unexpected rollback: %+v to %+v", current, target)
		require.Equal(t, releaseIdentity{tag: previousTag, variant: "lite"}, target, "unexpected rollback: %+v to %+v", current, target)
		return nil
	}
	require.NoError(t, m.Start(previousTag, true))
	writeMetadata("")
	require.Empty(t, m.Status().Previous, "cached confirmation advertised a changed identity")
	require.ErrorIs(t, m.Start(previousTag, true), ErrTarget, "accepted a changed rollback identity")
}

func releaseAssetBody(tag string, names ...string) string {
	var b strings.Builder
	b.WriteString(`{"tag_name":"`)
	b.WriteString(tag)
	b.WriteString(`","assets":[`)
	for i, name := range names {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"name":"`)
		b.WriteString(name)
		b.WriteString(`","state":"uploaded"}`)
	}
	b.WriteString(`]}`)
	return b.String()
}

func TestPreferencesRecoveryFromEmptyCorruptOrInvalidContent(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{name: "empty", content: ""},
		{name: "malformed JSON", content: "{broken"},
		{name: "invalid schedule time", content: `{"enabled":true,"time":"25:99"}`},
		{name: "missing time", content: `{"enabled":true}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := fixtureManager(t)
			var logs bytes.Buffer
			m.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			prefsPath := filepath.Join(m.dir, "preferences.json")
			require.NoError(t, os.WriteFile(prefsPath, []byte(tc.content), 0600))

			// Repeated status/scheduler reads return safe defaults and emit one bounded warning.
			wantDefault := Preferences{Enabled: false, Time: defaultTime, MigrateToPackage: preferenceBool(true)}
			for range 2 {
				got := m.Status().Preferences
				require.True(t, samePreferenceValues(got, wantDefault), "Status().Preferences = %+v, want disabled default", got)
			}
			now := time.Date(2026, 11, 7, 4, 0, 0, 0, time.Local)
			require.False(t, m.scheduled(context.Background(), func() time.Time { return now }), "scheduled() requested retry on recovered disabled defaults")
			require.Equal(t, 1, strings.Count(logs.String(), "level=WARN"), "expected 1 bounded warning:\n%s", logs.String())

			// Explicit SetPreferences repairs the file.
			want := Preferences{Enabled: true, Time: "05:30"}
			require.NoError(t, m.SetPreferences(want), "SetPreferences failed on corrupt file")
			want.MigrateToPackage = preferenceBool(true)
			got := m.Status().Preferences
			require.True(t, samePreferenceValues(got, want), "Status().Preferences after repair = %+v, want %+v", got, want)

			// Re-corrupting the file allows an eligible rollback to proceed and repair state.
			require.NoError(t, os.WriteFile(prefsPath, []byte(tc.content), 0600))
			starts := 0
			m.start = func(current installState, target releaseIdentity) error {
				starts++
				require.Equal(t, "v0.4.0", current.Current, "unexpected rollback: %+v to %+v", current, target)
				require.Equal(t, releaseIdentity{tag: "v0.3.0", variant: "full"}, target, "unexpected rollback: %+v to %+v", current, target)
				return nil
			}
			require.NoError(t, m.Start("v0.3.0", true), "rollback failed on corrupt preferences")
			require.Equal(t, 1, starts, "rollback starts")
			got = m.Status().Preferences
			require.True(t, samePreferenceValues(got, wantDefault), "Status().Preferences after rollback = %+v, want disabled default", got)
			require.Equal(t, 2, strings.Count(logs.String(), "level=WARN"), "expected 1 new warning after re-corruption (total 2):\n%s", logs.String())
		})
	}
}

func TestPreferencesReadFailureNotTreatedAsCorrupt(t *testing.T) {
	t.Run("directory at path", func(t *testing.T) {
		m := fixtureManager(t)
		prefsPath := filepath.Join(m.dir, "preferences.json")
		require.NoError(t, os.Mkdir(prefsPath, 0700))
		_, err := m.settings()
		require.Error(t, err, "settings() succeeded when preferences.json is a directory")
		require.Error(t, m.SetPreferences(Preferences{Enabled: true, Time: "05:00"}), "SetPreferences() succeeded when preferences.json is a directory")
		m.start = func(installState, releaseIdentity) error {
			require.FailNow(t, "rollback started despite preferences read failure")
			return nil
		}
		require.Error(t, m.Start("v0.3.0", true), "Start(rollback) succeeded when preferences.json is a directory")
	})

	t.Run("permission denied", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file permission checks")
		}
		m := fixtureManager(t)
		prefsPath := filepath.Join(m.dir, "preferences.json")
		require.NoError(t, os.WriteFile(prefsPath, []byte(`{"enabled":false,"time":"04:00"}`), 0000))
		t.Cleanup(func() { _ = os.Chmod(prefsPath, 0600) })

		_, err := m.settings()
		require.ErrorIs(t, err, os.ErrPermission, "settings()")
		require.ErrorIs(t, m.SetPreferences(Preferences{Enabled: true, Time: "05:00"}), os.ErrPermission, "SetPreferences()")
		m.start = func(installState, releaseIdentity) error {
			require.FailNow(t, "rollback started despite permission error")
			return nil
		}
		require.ErrorIs(t, m.Start("v0.3.0", true), os.ErrPermission, "Start(rollback)")
	})
}

func TestWritePrivateSyncsFileAndDirAndPropagatesErrors(t *testing.T) {
	restoreSyncHooks := func(t *testing.T) {
		t.Helper()
		origFile, origDir := syncFile, syncDir
		t.Cleanup(func() {
			syncFile, syncDir = origFile, origDir
		})
	}

	assertNoTempFiles := func(t *testing.T, dir string) {
		t.Helper()
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		for _, e := range entries {
			require.False(t, strings.HasPrefix(e.Name(), ".state-"), "leftover temp file in %s: %s", dir, e.Name())
		}
	}

	t.Run("syncs temp file and directory with private permissions", func(t *testing.T) {
		restoreSyncHooks(t)
		var fileSynced, dirSynced int
		syncFile = func(f *os.File) error {
			fileSynced++
			return f.Sync()
		}
		syncDir = func(d *os.File) error {
			dirSynced++
			return d.Sync()
		}
		dir := t.TempDir()
		require.NoError(t, writePrivate(dir, "preferences.json", []byte(`{"enabled":true,"time":"04:30"}`)))
		require.Equal(t, 1, fileSynced, "fileSynced=%d dirSynced=%d, want 1 each", fileSynced, dirSynced)
		require.Equal(t, 1, dirSynced, "fileSynced=%d dirSynced=%d, want 1 each", fileSynced, dirSynced)
		info, err := os.Stat(filepath.Join(dir, "preferences.json"))
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0600), info.Mode().Perm(), "preferences.json perm")
		assertNoTempFiles(t, dir)
	})

	t.Run("temp file sync error preserves existing file and cleans up", func(t *testing.T) {
		restoreSyncHooks(t)
		m := fixtureManager(t)
		initial := Preferences{Enabled: false, Time: "04:00"}
		require.NoError(t, m.SetPreferences(initial))
		beforeBytes, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
		require.NoError(t, err)

		syncErr := errors.New("injected file sync failure")
		syncFile = func(*os.File) error { return syncErr }
		err = m.SetPreferences(Preferences{Enabled: true, Time: "05:45"})
		require.ErrorIs(t, err, syncErr, "SetPreferences")
		afterBytes, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
		require.NoError(t, err)
		require.Equal(t, string(beforeBytes), string(afterBytes), "existing file changed on sync failure")
		want := initial
		want.MigrateToPackage = preferenceBool(true)
		got := m.Status().Preferences
		require.True(t, samePreferenceValues(got, want), "Status().Preferences = %+v, want %+v", got, want)
		assertNoTempFiles(t, m.dir)
	})

	t.Run("directory sync error is returned", func(t *testing.T) {
		restoreSyncHooks(t)
		m := fixtureManager(t)
		dirErr := errors.New("injected dir sync failure")
		syncDir = func(*os.File) error { return dirErr }
		err := m.SetPreferences(Preferences{Enabled: true, Time: "06:15"})
		require.ErrorIs(t, err, dirErr, "SetPreferences")
		assertNoTempFiles(t, m.dir)
	})
}

func TestReadInstallMetadataRegression(t *testing.T) {
	for _, tt := range []struct {
		name, metadata string
		want           installState
	}{
		{
			name: "last_fields_win",
			metadata: "current v9.0.0\nvariant full\nprevious v8.0.0\nprevious_variant lite\n" +
				"current v2.5.0\nvariant lite\nprevious v2.4.0\nprevious_variant full\n",
			want: installState{Current: "v2.5.0", Variant: "lite", Previous: releaseIdentity{tag: "v2.4.0", variant: "full"}},
		},
		{
			name:     "absent_history_variant_inherits_current",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\n",
			want:     installState{Current: "v2.5.0", Variant: "full", Previous: releaseIdentity{tag: "v2.4.0", variant: "full"}},
		},
		{
			name:     "last_empty_history_variant_disables_history",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\nprevious_variant lite\nprevious_variant \n",
			want:     installState{Current: "v2.5.0", Variant: "full"},
		},
		{
			name:     "invalid_last_current_tag_discards_state",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\ncurrent v2.5.0-rc.1\n",
		},
		{
			name:     "invalid_last_current_variant_discards_state",
			metadata: "current v2.5.0\nvariant full\nprevious v2.4.0\nvariant  lite\n",
		},
		{
			name:     "invalid_history_tag_preserves_current",
			metadata: "current v2.5.0\nvariant lite\nprevious v2.04.0\nprevious_variant full\n",
			want:     installState{Current: "v2.5.0", Variant: "lite"},
		},
		{
			name:     "lines_without_space_are_ignored",
			metadata: "current v2.5.0\r\nvariant full\r\nvariant\tlite\r\ncurrent\r\n",
			want:     installState{Current: "v2.5.0", Variant: "full"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, readInstall(strings.NewReader(tt.metadata)), "install state")
		})
	}

	t.Run("read_error_discards_state", func(t *testing.T) {
		r := io.MultiReader(
			strings.NewReader("current v2.5.0\nvariant full\nprevious v2.4.0\n"),
			iotest.ErrReader(errors.New("synthetic read error")),
		)
		require.Equal(t, installState{}, readInstall(r), "install state after read error")
	})

	t.Run("accepts_last_byte_without_reading_past_limit", func(t *testing.T) {
		const metadata = "current v2.5.0\nvariant lite\nprevious v2.4.0\nprevious_variant full"
		const trailing = "-ignored\nvariant unexpected\n"
		r := strings.NewReader(strings.Repeat("x", 512-len(metadata)-1) + "\n" + metadata + trailing)
		want := installState{Current: "v2.5.0", Variant: "lite", Previous: releaseIdentity{tag: "v2.4.0", variant: "full"}}
		assert.Equal(t, want, readInstall(r), "install state at read limit")
		assert.Equal(t, len(trailing), r.Len(), "unread bytes")
	})
}

func TestPackageMarkerStateRegression(t *testing.T) {
	tests := []struct {
		name        string
		owner       string
		ownerMode   os.FileMode
		transaction string
		lookupError bool
		managed     bool
		blocked     error
	}{
		{name: "no_markers"},
		{name: "full_owner_at_limit", owner: "keenproxy" + strings.Repeat(" ", 23), managed: true},
		{name: "lite_owner_with_whitespace", owner: " \tkeenproxy-lite\n", managed: true},
		{name: "unknown_owner", owner: "keenproxy-other", blocked: ErrUnavailable},
		{name: "owner_over_limit", owner: "keenproxy" + strings.Repeat(" ", 24), blocked: ErrUnavailable},
		{name: "owner_directory", ownerMode: os.ModeDir, blocked: ErrUnavailable},
		{name: "owner_symlink_to_valid_file", owner: "keenproxy", ownerMode: os.ModeSymlink, blocked: ErrUnavailable},
		{name: "migration_without_owner", transaction: "migration-in-progress", blocked: ErrBusy},
		{name: "install_overrides_managed_owner", owner: "keenproxy", transaction: "package-install-in-progress", managed: true, blocked: ErrBusy},
		{name: "migration_overrides_unknown_owner", owner: "unrecognized", transaction: "migration-in-progress", blocked: ErrBusy},
		{name: "lookup_errors_remain_busy", lookupError: true, blocked: ErrBusy},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, contents string) {
				t.Helper()
				require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600))
			}
			write("release", "current v1.2.3\nvariant full\n")
			const owner = "package-owner"
			switch tt.ownerMode {
			case os.ModeDir:
				require.NoError(t, os.Mkdir(filepath.Join(dir, owner), 0700))
			case os.ModeSymlink:
				write("owner-target", tt.owner)
				require.NoError(t, os.Symlink("owner-target", filepath.Join(dir, owner)))
			default:
				if tt.owner != "" {
					write(owner, tt.owner)
				}
			}
			if tt.transaction != "" {
				write(tt.transaction, "")
			}
			metadata := filepath.Join(dir, "release")
			if tt.lookupError {
				// A self-referential link in the parent path fails lookup
				// without depending on the test process's permissions.
				require.NoError(t, os.Symlink("loop", filepath.Join(dir, "loop")))
				metadata = filepath.Join(dir, "loop", "release")
			}
			m := &Manager{prefix: dir, dir: dir, metadata: metadata}
			managed, pending, blocked := m.packageState()
			wantPending := tt.transaction != "" || tt.lookupError
			require.Equal(t, tt.managed, managed, "package state managed")
			require.Equal(t, wantPending, pending, "package state pending")
			require.Equal(t, tt.blocked, blocked, "package state blocked")
		})
	}
}

func TestPackageMarkerStateWithoutMetadataRegression(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	// A marker in the working directory is unrelated to an unconfigured manager.
	require.NoError(t, os.WriteFile("package-owner", []byte("keenproxy\n"), 0600))
	m := &Manager{prefix: dir, dir: dir}
	managed, pending, blocked := m.packageState()
	require.False(t, managed, "package state without metadata managed")
	require.False(t, pending, "package state without metadata pending")
	require.NoError(t, blocked, "package state without metadata blocked")
}

func writeUpdateAdmissionFixture(t *testing.T, path, text string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(text), 0600))
}

func TestCheckedUpdateAdmissionRegression(t *testing.T) {
	t.Run("nil_manager", func(t *testing.T) {
		var m *Manager
		require.ErrorIs(t, m.Start("v0.5.0", false), ErrUnavailable)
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
				assert.Equal(t, "v0.4.0", current.Current, "start installation: %+v", current)
				assert.Equal(t, "full", current.Variant, "start installation: %+v", current)
				assert.Equal(t, releaseIdentity{tag: "v0.5.0", variant: "full"}, target, "start target")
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
				if assert.ErrorAs(t, err, &pathErr, "rollback want preferences read error") {
					assert.Equal(t, filepath.Join(metadata, "preferences.json"), pathErr.Path)
				}
			} else {
				assert.ErrorIs(t, err, tt.wantErr)
			}
			wantStarts := 0
			if errors.Is(tt.wantErr, launchErr) {
				wantStarts = 1
			}
			assert.Equal(t, wantStarts, starts, "start count")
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
				require.NoError(t, os.Mkdir(blocked, 0700))
				blockedMetadata = filepath.Join(blocked, "installed")
				writeUpdateAdmissionFixture(t, blockedMetadata, installation)
				writeUpdateAdmissionFixture(t, filepath.Join(blocked, "package-install-in-progress"), "")
			}
			prefs := filepath.Join(dir, "preferences.json")
			if tt.prefs == "" {
				require.NoError(t, os.Mkdir(prefs, 0700))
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
					assert.Failf(t, "unexpected release check", "%s %s", r.Method, r.URL)
					return nil, errors.New("no synthetic release")
				}
				if tt.cancelAtCheck {
					go cancel()
					<-ctx.Done()
					assert.ErrorIs(t, r.Context().Err(), context.Canceled, "release check did not inherit service cancellation")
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
			retry := m.scheduled(ctx, func() time.Time {
				steps = append(steps, "clock")
				current := first
				first = second
				return current
			})
			assert.False(t, retry, "scheduled a retry without an attempted start")
			if len(tt.want) == 0 {
				assert.Empty(t, steps, "admission steps")
			} else {
				assert.Equal(t, tt.want, steps, "admission steps")
			}
			if tt.prefs != "" {
				got, err := os.ReadFile(prefs)
				if assert.NoError(t, err, "skipped update changed preferences") {
					assert.Equal(t, tt.prefs, string(got), "skipped update changed preferences")
				}
			}
		})
	}
}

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
		require.NoError(t, os.Remove(m.metadata))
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
		require.NoError(t, os.Remove(m.metadata))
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
		require.NoError(t, os.Remove(path))
		require.NoError(t, os.Mkdir(path, 0700))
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
				assert.Failf(t, "cache writer timeout", "cache writer did not finish within %s", writerTimeout)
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
	require.NoError(t, os.WriteFile(filepath.Join(m.dir, name), []byte(content), 0600))
}

func assertStatusVisibility(t *testing.T, got, want Status) {
	t.Helper()
	if want.Available {
		_, err := time.Parse(time.RFC3339, got.RouterTime)
		assert.NoError(t, err, "router time = %q, want RFC3339 time", got.RouterTime)
		got.RouterTime = ""
	}
	require.Equal(t, want, got, "update status")
}

func TestSanitizeInstallerLog(t *testing.T) {
	raw := []byte("line1\r\nstep 1\rstep 2\n\tcol1\x00\x07\x1b[32mok\x7f\xff\n")
	got := sanitizeInstallerLog(raw)
	require.True(t, utf8.ValidString(got))
	require.Equal(t, "line1\nstep 1\nstep 2\n\tcol1[32mok\uFFFD\n", got)
}
