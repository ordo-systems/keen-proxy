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
	if !strings.Contains(logs.String(), "release check failed") ||
		!strings.Contains(logs.String(), "previous release is not a native rollback target") ||
		strings.Contains(logs.String(), "private-marker") {
		t.Fatalf("unexpected release diagnostics: %s", logs.String())
	}
}

func fixtureManager(t *testing.T) *Manager {
	t.Helper()
	dir := t.TempDir()
	metadata := filepath.Join(dir, "release")
	if err := os.WriteFile(metadata, []byte("current v0.4.0\nprevious v0.3.0\nvariant full\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return &Manager{metadata: metadata, dir: dir, log: slog.Default(), arch: "arm64"}
}

func writeRawOptOutFixture(t *testing.T, m *Manager) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(filepath.Dir(m.metadata), "raw-only"), []byte("1\n"), 0600); err != nil {
		t.Fatal(err)
	}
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
			if got := m.Status(); got.Latest != "v0.5.0" || got.Previous != "v0.3.0" {
				t.Fatalf("release targets were unavailable before the marker: %+v", got)
			}
			m.checked = time.Time{}
			m.client = &http.Client{Transport: releaseTransport(func(*http.Request) (*http.Response, error) {
				if tc.blocked == nil {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
				}
				t.Fatal("blocked ownership opened a release check")
				return nil, nil
			})}
			m.start = func(installState, releaseIdentity) error {
				t.Fatal("ownership accepted a raw bootstrap worker")
				return nil
			}
			now := time.Date(2026, 11, 7, 4, 30, 0, 0, time.Local)
			prefs := Preferences{Enabled: true, Time: "04:30"}
			if err := m.SetPreferences(prefs); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(m.dir, tc.marker), []byte(tc.contents), 0600); err != nil {
				t.Fatal(err)
			}
			m.Check(context.Background(), true)
			got := m.Status()
			if tc.blocked != nil {
				if got.Available || got.Previous != "" || got.Latest != "" ||
					got.Preferences.Enabled || got.Current != "v0.4.0" {
					t.Fatalf("blocked ownership still offered updates: %+v", got)
				}
				if err := m.SetPreferences(Preferences{Time: "08:00"}); !errors.Is(err, tc.blocked) {
					t.Fatalf("schedule change = %v, want %v", err, tc.blocked)
				}
				for _, rollback := range []bool{false, true} {
					target := "v0.5.0"
					if rollback {
						target = "v0.3.0"
					}
					if err := m.Start(target, rollback); !errors.Is(err, tc.blocked) {
						t.Fatalf("blocked release %s = %v, want %v", target, err, tc.blocked)
					}
				}
				if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, tc.blocked) {
					t.Fatalf("blocked migration = %v, want %v", err, tc.blocked)
				}
				if m.scheduled(context.Background(), func() time.Time { return now }) {
					t.Fatal("scheduler requested a retry despite the marker")
				}
				if saved, err := m.settings(); err != nil || !samePreferenceValues(saved.Preferences, prefs) || saved.AttemptDate != "" {
					t.Fatalf("blocked operations modified scheduling state: %+v, %v", saved, err)
				}
				return
			}
			if !got.Available || !got.PackageManaged || got.Previous != "" || got.Latest != "" ||
				got.PackageMigrationAvailable || got.Current != "v0.4.0" {
				t.Fatalf("package-owned status is wrong: %+v", got)
			}
			status, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(status, []byte(`"package_managed":true`)) ||
				bytes.Contains(status, []byte(`"package_migration_available"`)) {
				t.Fatalf("incorrect package ownership status: %s", status)
			}
			if err := m.SetPreferences(Preferences{Enabled: true, Time: "08:00"}); err != nil {
				t.Fatalf("schedule change on package-managed install failed: %v", err)
			}
			if err := m.Start("v0.3.0", true); !errors.Is(err, ErrTarget) {
				t.Fatalf("package-managed rollback = %v, want ErrTarget", err)
			}
			if err := m.Start("v0.5.0", false); !errors.Is(err, ErrTarget) {
				t.Fatalf("package update without compatible assets = %v, want ErrTarget", err)
			}
			if err := m.MigrateToPackage("v0.5.0"); !errors.Is(err, ErrMigrationUnavailable) {
				t.Fatalf("package-managed migration = %v, want ErrMigrationUnavailable", err)
			}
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
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%d assets, %d bytes, signing asset uploaded=%t", len(assets), len(body), uploaded)
		release, err := decodeRelease(bytes.NewReader(body), "full", "arm64", "entware")
		if err != nil || release.tag != "v0.5.0" || release.offersPackage("keenproxy.pem") != uploaded {
			t.Fatalf("could not enumerate checked release and package assets: %v, %v", release.tag, err)
		}
	}
}

func TestScheduledInstallRefreshesReleaseAndPersistsAttempt(t *testing.T) {
	m := fixtureManager(t)
	writeRawOptOutFixture(t, m)
	now := time.Date(2026, 11, 7, 4, 30, 0, 0, time.Local)
	var checks, starts int
	m.client = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
		checks++
		if r.URL.String() != latestReleaseURL {
			t.Fatalf("unexpected release source: %s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(
			`{"tag_name":"v0.5.0","assets":[{"name":"keenproxy-linux-arm64","state":"uploaded"},` +
				`{"name":"S99keenproxy","state":"uploaded"},{"name":"install.sh","state":"uploaded"},{"name":"SHA256SUMS","state":"uploaded"}]}`))}, nil
	})}
	m.start = func(current installState, target releaseIdentity) error {
		starts++
		if current.Current != "v0.4.0" || target != (releaseIdentity{tag: "v0.5.0", variant: "full"}) {
			t.Fatalf("unexpected scheduled transition: %+v to %+v", current, target)
		}
		return nil
	}
	if p := m.Status().Preferences; p.Enabled || p.Time != defaultTime {
		t.Fatalf("unsafe defaults: %+v", p)
	}
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "4:30"}); !errors.Is(err, ErrPreferences) {
		t.Fatalf("accepted invalid time: %v", err)
	}
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now.Add(-time.Minute), now, now.Add(30 * time.Second)} {
		m.scheduled(context.Background(), func() time.Time { return at })
	}
	if checks != 1 || starts != 1 {
		t.Fatalf("checks=%d starts=%d, want one each", checks, starts)
	}
	if status := m.Status(); !status.Available || status.Latest != "v0.5.0" || status.CheckFailed {
		t.Fatalf("wrong availability: %+v", status)
	}
	if s, err := m.settings(); err != nil || s.AttemptDate != now.Format(time.DateOnly) {
		t.Fatalf("attempt was not persisted: %+v, %v", s, err)
	}
}

func TestScheduledInstallDoesNotStartAfterMinute(t *testing.T) {
	m := fixtureManager(t)
	writeRawOptOutFixture(t, m)
	now := time.Date(2026, 11, 7, 4, 30, 55, 0, time.Local)
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
		t.Fatal(err)
	}
	m.client = &http.Client{Transport: releaseTransport(func(_ *http.Request) (*http.Response, error) {
		now = now.Add(10 * time.Second)
		body := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "SHA256SUMS", "S99keenproxy", "install.sh")
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	m.start = func(installState, releaseIdentity) error {
		t.Fatal("launch after the scheduled minute")
		return nil
	}
	if m.scheduled(context.Background(), func() time.Time { return now }) {
		t.Fatal("requested a retry outside the scheduled minute")
	}
	if s, err := m.settings(); err != nil || s.AttemptDate != "" {
		t.Fatalf("skipped attempt was persisted: %+v, %v", s, err)
	}
}

func TestScheduledInstallWarnsWhenBusyRecoveryFails(t *testing.T) {
	m := fixtureManager(t)
	writeRawOptOutFixture(t, m)
	var logs bytes.Buffer
	m.log = slog.New(slog.NewTextHandler(&logs, nil))
	now := time.Date(2026, 11, 7, 4, 30, 0, 0, time.Local)
	if err := m.SetPreferences(Preferences{Enabled: true, Time: "04:30"}); err != nil {
		t.Fatal(err)
	}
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

	if m.scheduled(t.Context(), func() time.Time { return now }) {
		t.Error("requested a retry despite failure to restore the previous attempt state")
	}
	if s, err := m.settings(); err != nil || s.AttemptDate != "2026-11-07" {
		t.Errorf("expected persisted attempt to survive failed recovery: %+v, %v", s, err)
	}
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, "level=WARN") && strings.Contains(line, ErrBusy.Error()) &&
			strings.Contains(line, restoreFailure) {
			return
		}
	}
	t.Errorf("expected a warning with both the busy and recovery errors; got %q", logs.String())
}

func TestRollbackDisablesAutoInstallOnlyWhenAccepted(t *testing.T) {
	m := fixtureManager(t)
	prefs := Preferences{Enabled: true, Time: "04:30"}
	if err := m.SetPreferences(prefs); err != nil {
		t.Fatal(err)
	}
	if err := m.Start("v0.2.0", true); !errors.Is(err, ErrTarget) {
		t.Fatalf("accepted a stale rollback target: %v", err)
	}
	m.start = func(installState, releaseIdentity) error { return ErrBusy }
	if err := m.Start("v0.3.0", true); !errors.Is(err, ErrBusy) {
		t.Fatalf("expected busy: %v", err)
	}
	wantPrefs := Preferences{Enabled: true, Time: "04:30", MigrateToPackage: preferenceBool(true)}
	if got := m.Status().Preferences; !samePreferenceValues(got, wantPrefs) {
		t.Fatalf("failed launch changed preferences: %+v", got)
	}
	m.start = func(current installState, target releaseIdentity) error {
		if current.Current != "v0.4.0" || target != (releaseIdentity{tag: "v0.3.0", variant: "full"}) {
			t.Fatalf("unexpected rollback: %+v to %+v", current, target)
		}
		return nil
	}
	if err := m.Start("v0.3.0", true); err != nil {
		t.Fatal(err)
	}
	if m.Status().Preferences.Enabled {
		t.Fatal("rollback left automatic installation enabled")
	}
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
		t.Fatal("update scheduler outlived its service")
	}
}

func TestSchedulerRetriesBusyAfterStartupCheckCrossesMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := fixtureManager(t)
		writeRawOptOutFixture(t, m)
		time.Sleep(55 * time.Second)
		dueAt := time.Now().Truncate(time.Minute).Add(time.Minute)
		if err := m.SetPreferences(Preferences{Enabled: true, Time: dueAt.Format("15:04")}); err != nil {
			t.Fatal(err)
		}
		m.client = &http.Client{Transport: releaseTransport(func(_ *http.Request) (*http.Response, error) {
			time.Sleep(10 * time.Second)
			body := releaseAssetBody("v0.5.0", "keenproxy-linux-arm64", "SHA256SUMS", "S99keenproxy", "install.sh")
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		var starts int
		m.start = func(installState, releaseIdentity) error {
			if time.Now().Truncate(time.Minute) != dueAt {
				t.Fatalf("launch outside the scheduled minute: %v", time.Now())
			}
			starts++
			if starts == 1 {
				return ErrBusy
			}
			cancel()
			return nil
		}
		m.Run(ctx)
		if starts != 2 {
			t.Fatalf("got %d launches, want a retry in the scheduled minute", starts)
		}
		if s, err := m.settings(); err != nil || s.AttemptDate != dueAt.Format(time.DateOnly) {
			t.Fatalf("attempt was not persisted: %+v, %v", s, err)
		}
	})
}

func TestReleaseCheckRejectsMalformedAndIncompleteResponses(t *testing.T) {
	for _, body := range []string{"{", `{"tag_name":"v0.5.0","assets":[]}`, `{"tag_name":"v0.5.0","draft":true}`} {
		if _, err := decodeRelease(strings.NewReader(body), "full", "arm64", "entware"); err == nil {
			t.Errorf("accepted unavailable release response %q", body)
		}
	}
}

func TestReleaseMustBeStableAndComplete(t *testing.T) {
	assets := []string{"keenproxy-linux-arm64", "install.sh", "S99keenproxy", "SHA256SUMS"}
	if !releaseReady("v0.4.0", assets, "full", "arm64", "entware") {
		t.Fatal("complete stable release was rejected")
	}
	if releaseReady("v0.4.0-rc.1", assets, "full", "arm64", "entware") ||
		releaseReady("v0.4.0", assets[:3], "full", "arm64", "entware") ||
		releaseReady("v0.4.0", assets, "lite", "arm64", "entware") ||
		releaseReady("v0.4.0", assets, "full", "arm64", "openwrt") {
		t.Fatal("pre-release, incomplete release, wrong variant, or native-incomplete release accepted")
	}
	if !newer("v0.10.0", "v0.9.9") || newer("v0.3.0", "v0.3.0") || newer("v0.3.0", "v0.4.0") {
		t.Fatal("release ordering is incorrect")
	}
	if newer("v0.5.0-rc.1", "v0.4.0") || newer("v0.5.0", "v0.4.0-rc.1") {
		t.Fatal("an unstable version entered the update comparison")
	}
}

func TestScheduleUsesLocalMinuteAndOnlyOneAttempt(t *testing.T) {
	now := time.Date(2026, 11, 7, 4, 30, 12, 0, time.FixedZone("router", 3*3600))
	prefs := Preferences{Enabled: true, Time: "04:30"}
	if !due(prefs, "", now) || due(prefs, "2026-11-07", now) || due(prefs, "", now.Add(time.Minute)) ||
		due(Preferences{Time: "04:30"}, "", now) {
		t.Fatal("schedule ignored the local minute, previous attempt, or disabled setting")
	}
}

func TestParseInstallMetadata(t *testing.T) {
	state := readInstall(strings.NewReader("current v0.4.0\nprevious v0.3.0\nvariant lite\n"))
	if state.Current != "v0.4.0" || state.Previous != (releaseIdentity{tag: "v0.3.0", variant: "lite"}) || state.Variant != "lite" {
		t.Fatalf("unexpected install state: %+v", state)
	}
	if state := readInstall(strings.NewReader("current ../../unsafe\nvariant full\n")); state.Current != "" {
		t.Fatal("accepted invalid installed tag")
	}
	for _, history := range []string{
		"previous v0.3.0\nprevious_variant \n",
		"previous v0.3.0\nprevious_variant unknown\n",
		"previous v0.4.0\n",
		"previous v0.4.0\nprevious_variant full\n",
	} {
		state := readInstall(strings.NewReader("current v0.4.0\nvariant lite\n" + history))
		if state.Current != "v0.4.0" || state.Previous.tag != "" {
			t.Fatalf("invalid or same-tag rollback identity: %+v", state)
		}
	}
}

func TestNativeReleaseDecodeRequiresOpenWrtAsset(t *testing.T) {
	for _, arch := range []string{"amd64", "386", "armv5", "arm64", "mipsle", "mipsbe"} {
		entware := []string{"keenproxy-linux-" + arch, "install.sh", "S99keenproxy", "SHA256SUMS"}
		if !releaseReady("v0.4.0", entware, "full", arch, "entware") {
			t.Fatalf("complete Entware %s release was rejected", arch)
		}
		if releaseReady("v0.4.0", entware, "full", arch, "openwrt") {
			t.Fatalf("native %s release without keenproxy.openwrt was accepted", arch)
		}
		native := []string{"keenproxy-linux-" + arch, "SHA256SUMS", "keenproxy.openwrt"}
		if !releaseReady("v0.4.0", native, "full", arch, "openwrt") {
			t.Fatalf("complete native %s release was rejected", arch)
		}
		if releaseReady("v0.4.0", native, "full", arch, "entware") {
			t.Fatalf("Entware accepted a %s release without S99keenproxy and install.sh", arch)
		}
		lite := []string{"keenproxy-lite-linux-" + arch, "SHA256SUMS", "keenproxy.openwrt"}
		if !releaseReady("v0.4.0", lite, "lite", arch, "openwrt") || releaseReady("v0.4.0", lite, "full", arch, "openwrt") {
			t.Fatalf("native lite asset selection failed for %s", arch)
		}
	}
	if releaseReady("v0.4.0", []string{"keenproxy-linux-arm", "SHA256SUMS", "keenproxy.openwrt"}, "full", "armv5", "openwrt") ||
		releaseReady("v0.4.0", []string{"keenproxy-linux-mips", "SHA256SUMS", "keenproxy.openwrt"}, "full", "mipsbe", "openwrt") ||
		releaseReady("v0.4.0", []string{"keenproxy-linux-amd64", "SHA256SUMS", "keenproxy.openwrt", "trusttunnel"}, "full", "amd64", "debian") {
		t.Fatal("unmapped suffix, helper asset, or unknown platform was treated as a complete release")
	}

	entwareBody := releaseAssetBody("v0.5.0", "keenproxy-linux-amd64", "S99keenproxy", "install.sh", "SHA256SUMS")
	if release, err := decodeRelease(strings.NewReader(entwareBody), "full", "amd64", "entware"); err != nil || release.tag != "v0.5.0" {
		t.Fatalf("Entware release rejected: %v %s", err, release.tag)
	}
	if _, err := decodeRelease(strings.NewReader(entwareBody), "full", "amd64", "openwrt"); err == nil {
		t.Fatal("decoded a native release without keenproxy.openwrt")
	}
	pending := `{"tag_name":"v0.5.0","assets":[{"name":"keenproxy-linux-amd64","state":"uploaded"},{"name":"SHA256SUMS","state":"uploaded"},{"name":"keenproxy.openwrt","state":"starter"}]}`
	if _, err := decodeRelease(strings.NewReader(pending), "full", "amd64", "openwrt"); err == nil {
		t.Fatal("pending keenproxy.openwrt asset was treated as uploaded")
	}
	nativeBody := releaseAssetBody("v0.5.0", "keenproxy-lite-linux-mipsbe", "SHA256SUMS", "keenproxy.openwrt")
	if release, err := decodeRelease(strings.NewReader(nativeBody), "lite", "mipsbe", "openwrt"); err != nil || release.tag != "v0.5.0" {
		t.Fatalf("complete native release rejected: %v %s", err, release.tag)
	}
	if _, err := decodeRelease(strings.NewReader(nativeBody), "lite", "mipsbe", "entware"); err == nil {
		t.Fatal("Entware accepted a release without S99keenproxy and install.sh")
	}
}

func TestEntwareStatusStillAdvertisesRecordedRollback(t *testing.T) {
	m := fixtureManager(t)
	m.platform = "entware"
	if m.Status().Previous != "v0.3.0" {
		t.Fatal("Entware hid a recorded rollback")
	}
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
			if err := m.SetPreferences(prefs); err != nil {
				t.Fatal(err)
			}
			starts := 0
			m.start = func(_ installState, target releaseIdentity) error {
				starts++
				if target != (releaseIdentity{tag: previousTag, variant: "full"}) {
					t.Fatalf("unexpected rollback target: %+v", target)
				}
				return nil
			}
			assertRejected := func() {
				t.Helper()
				if err := m.Start(previousTag, true); !errors.Is(err, ErrTarget) {
					t.Fatalf("native rollback was not rejected: %v", err)
				}
				wantPrefs := prefs
				wantPrefs.MigrateToPackage = preferenceBool(true)
				if s := m.Status(); s.Previous != "" || !samePreferenceValues(s.Preferences, wantPrefs) || starts != 0 {
					t.Fatalf("unavailable rollback advertised or changed state: %+v, starts=%d", s, starts)
				}
			}
			assertRejected()
			m.client = &http.Client{Transport: releaseTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.String() {
				case latestReleaseURL:
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(latest))}, nil
				case previousURL:
					return &http.Response{StatusCode: tc.code, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
				default:
					t.Errorf("unexpected release source: %s", r.URL)
					return nil, errors.New("unexpected release source")
				}
			})}
			m.Check(context.Background(), true)
			status := m.Status()
			if status.Latest != "v0.5.0" || status.CheckFailed {
				t.Fatalf("previous release affected the latest check: %+v", status)
			}
			if !tc.ready {
				assertRejected()
				return
			}
			if status.Previous != previousTag {
				t.Fatalf("complete native rollback was hidden: %+v", status)
			}
			if err := m.Start(previousTag, true); err != nil {
				t.Fatal(err)
			}
			if starts != 1 || m.Status().Preferences.Enabled {
				t.Fatalf("validated rollback did not launch exactly once and disable automatic updates: starts=%d", starts)
			}
		})
	}
}

func TestNativeRollbackUsesConfirmedPreviousIdentity(t *testing.T) {
	const tag, previousTag = "v0.4.0", "v0.3.0"
	m := fixtureManager(t)
	m.platform = "openwrt"
	writeMetadata := func(history string) {
		t.Helper()
		if err := os.WriteFile(m.metadata, []byte("current "+tag+"\nprevious "+previousTag+"\nvariant full\n"+history), 0600); err != nil {
			t.Fatal(err)
		}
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
			t.Fatalf("unexpected release source: %s", r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	m.Check(context.Background(), true)
	if got := m.Status().Previous; got != previousTag {
		t.Fatalf("previous release = %q, want %s", got, previousTag)
	}
	if err := m.Start(previousTag, false); !errors.Is(err, ErrTarget) {
		t.Fatalf("accepted rollback target as an ordinary update: %v", err)
	}
	m.start = func(current installState, target releaseIdentity) error {
		if current.Current != tag || current.Variant != "full" ||
			target != (releaseIdentity{tag: previousTag, variant: "lite"}) {
			t.Fatalf("unexpected rollback: %+v to %+v", current, target)
		}
		return nil
	}
	if err := m.Start(previousTag, true); err != nil {
		t.Fatal(err)
	}
	writeMetadata("")
	if got := m.Status().Previous; got != "" {
		t.Fatalf("cached confirmation advertised a changed identity: %s", got)
	}
	if err := m.Start(previousTag, true); !errors.Is(err, ErrTarget) {
		t.Fatalf("accepted a changed rollback identity: %v", err)
	}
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
			if err := os.WriteFile(prefsPath, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}

			// Repeated status/scheduler reads return safe defaults and emit one bounded warning.
			wantDefault := Preferences{Enabled: false, Time: defaultTime, MigrateToPackage: preferenceBool(true)}
			for range 2 {
				if got := m.Status().Preferences; !samePreferenceValues(got, wantDefault) {
					t.Fatalf("Status().Preferences = %+v, want disabled default", got)
				}
			}
			now := time.Date(2026, 11, 7, 4, 0, 0, 0, time.Local)
			if m.scheduled(context.Background(), func() time.Time { return now }) {
				t.Fatal("scheduled() requested retry on recovered disabled defaults")
			}
			if count := strings.Count(logs.String(), "level=WARN"); count != 1 {
				t.Fatalf("expected 1 bounded warning, got %d:\n%s", count, logs.String())
			}

			// Explicit SetPreferences repairs the file.
			want := Preferences{Enabled: true, Time: "05:30"}
			if err := m.SetPreferences(want); err != nil {
				t.Fatalf("SetPreferences failed on corrupt file: %v", err)
			}
			want.MigrateToPackage = preferenceBool(true)
			if got := m.Status().Preferences; !samePreferenceValues(got, want) {
				t.Fatalf("Status().Preferences after repair = %+v, want %+v", got, want)
			}

			// Re-corrupting the file allows an eligible rollback to proceed and repair state.
			if err := os.WriteFile(prefsPath, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			starts := 0
			m.start = func(current installState, target releaseIdentity) error {
				starts++
				if current.Current != "v0.4.0" || target != (releaseIdentity{tag: "v0.3.0", variant: "full"}) {
					t.Fatalf("unexpected rollback: %+v to %+v", current, target)
				}
				return nil
			}
			if err := m.Start("v0.3.0", true); err != nil {
				t.Fatalf("rollback failed on corrupt preferences: %v", err)
			}
			if starts != 1 {
				t.Fatalf("rollback starts = %d, want 1", starts)
			}
			if got := m.Status().Preferences; !samePreferenceValues(got, wantDefault) {
				t.Fatalf("Status().Preferences after rollback = %+v, want disabled default", got)
			}
			if count := strings.Count(logs.String(), "level=WARN"); count != 2 {
				t.Fatalf("expected 1 new warning after re-corruption (total 2), got %d:\n%s", count, logs.String())
			}
		})
	}
}

func TestPreferencesReadFailureNotTreatedAsCorrupt(t *testing.T) {
	t.Run("directory at path", func(t *testing.T) {
		m := fixtureManager(t)
		prefsPath := filepath.Join(m.dir, "preferences.json")
		if err := os.Mkdir(prefsPath, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := m.settings(); err == nil {
			t.Fatal("settings() succeeded when preferences.json is a directory")
		}
		if err := m.SetPreferences(Preferences{Enabled: true, Time: "05:00"}); err == nil {
			t.Fatal("SetPreferences() succeeded when preferences.json is a directory")
		}
		m.start = func(installState, releaseIdentity) error {
			t.Fatal("rollback started despite preferences read failure")
			return nil
		}
		if err := m.Start("v0.3.0", true); err == nil {
			t.Fatal("Start(rollback) succeeded when preferences.json is a directory")
		}
	})

	t.Run("permission denied", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses file permission checks")
		}
		m := fixtureManager(t)
		prefsPath := filepath.Join(m.dir, "preferences.json")
		if err := os.WriteFile(prefsPath, []byte(`{"enabled":false,"time":"04:00"}`), 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(prefsPath, 0600) })

		if _, err := m.settings(); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("settings() err = %v, want os.ErrPermission", err)
		}
		if err := m.SetPreferences(Preferences{Enabled: true, Time: "05:00"}); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("SetPreferences() err = %v, want os.ErrPermission", err)
		}
		m.start = func(installState, releaseIdentity) error {
			t.Fatal("rollback started despite permission error")
			return nil
		}
		if err := m.Start("v0.3.0", true); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Start(rollback) err = %v, want os.ErrPermission", err)
		}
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
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".state-") {
				t.Fatalf("leftover temp file in %s: %s", dir, e.Name())
			}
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
		if err := writePrivate(dir, "preferences.json", []byte(`{"enabled":true,"time":"04:30"}`)); err != nil {
			t.Fatal(err)
		}
		if fileSynced != 1 || dirSynced != 1 {
			t.Fatalf("fileSynced=%d dirSynced=%d, want 1 each", fileSynced, dirSynced)
		}
		info, err := os.Stat(filepath.Join(dir, "preferences.json"))
		if err != nil {
			t.Fatal(err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Fatalf("preferences.json perm = %#o, want 0600", perm)
		}
		assertNoTempFiles(t, dir)
	})

	t.Run("temp file sync error preserves existing file and cleans up", func(t *testing.T) {
		restoreSyncHooks(t)
		m := fixtureManager(t)
		initial := Preferences{Enabled: false, Time: "04:00"}
		if err := m.SetPreferences(initial); err != nil {
			t.Fatal(err)
		}
		beforeBytes, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
		if err != nil {
			t.Fatal(err)
		}

		syncErr := errors.New("injected file sync failure")
		syncFile = func(*os.File) error { return syncErr }
		err = m.SetPreferences(Preferences{Enabled: true, Time: "05:45"})
		if !errors.Is(err, syncErr) {
			t.Fatalf("SetPreferences err = %v, want %v", err, syncErr)
		}
		afterBytes, err := os.ReadFile(filepath.Join(m.dir, "preferences.json"))
		if err != nil {
			t.Fatal(err)
		}
		if string(afterBytes) != string(beforeBytes) {
			t.Fatalf("existing file changed on sync failure: got %q, want %q", afterBytes, beforeBytes)
		}
		want := initial
		want.MigrateToPackage = preferenceBool(true)
		if got := m.Status().Preferences; !samePreferenceValues(got, want) {
			t.Fatalf("Status().Preferences = %+v, want %+v", got, want)
		}
		assertNoTempFiles(t, m.dir)
	})

	t.Run("directory sync error is returned", func(t *testing.T) {
		restoreSyncHooks(t)
		m := fixtureManager(t)
		dirErr := errors.New("injected dir sync failure")
		syncDir = func(*os.File) error { return dirErr }
		err := m.SetPreferences(Preferences{Enabled: true, Time: "06:15"})
		if !errors.Is(err, dirErr) {
			t.Fatalf("SetPreferences err = %v, want %v", err, dirErr)
		}
		assertNoTempFiles(t, m.dir)
	})
}
