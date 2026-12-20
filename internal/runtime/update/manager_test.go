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
	"testing"
	"testing/synctest"
	"time"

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
