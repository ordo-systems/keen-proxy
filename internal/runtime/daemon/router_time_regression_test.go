package daemon

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/routertime"
	"github.com/stretchr/testify/require"
)

func writeRouterTimeFixture(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func routerTimeSourcesForTest(root string) routertime.Sources {
	return routertime.Sources{
		OpenWRTConfig: filepath.Join(root, "etc/config/system"),
		TZFiles:       []string{filepath.Join(root, "var/TZ"), filepath.Join(root, "etc/TZ")},
		Localtime:     filepath.Join(root, "etc/localtime"),
	}
}

func TestStatusReportsRouterTimezoneAndRefreshes(t *testing.T) {
	root := t.TempDir()
	src := routerTimeSourcesForTest(root)
	fixedNow := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	started := time.Date(2026, time.December, 18, 10, 0, 0, 0, time.UTC)
	var seenNow time.Time
	d := &Daemon{
		cfg:     &model.Config{},
		started: started,
		daemonHooks: daemonHooks{
			routerTime: func(now time.Time) routertime.Settings {
				seenNow = now
				return routertime.Resolve(src, fixedNow)
			},
		},
	}

	writeRouterTimeFixture(t, src.TZFiles[0], "MSK-3\n")
	before := time.Now()
	st := d.Status(t.Context())
	after := time.Now()
	require.False(t, seenNow.IsZero(), "resolver instant = %v, want current instant within [%v, %v]", seenNow, before, after)
	require.False(t, seenNow.Before(before), "resolver instant = %v, want >= %v", seenNow, before)
	require.False(t, seenNow.After(after), "resolver instant = %v, want <= %v", seenNow, after)
	require.Empty(t, st.RouterTimezone)
	require.NotNil(t, st.RouterUTCOffsetMinutes)
	require.Equal(t, 180, *st.RouterUTCOffsetMinutes)
	require.True(t, st.Started.Equal(started), "status changed started instant: %v, want %v", st.Started, started)

	writeRouterTimeFixture(t, src.TZFiles[0], "VLAT-10\n")
	st = d.Status(t.Context())
	require.Empty(t, st.RouterTimezone)
	require.NotNil(t, st.RouterUTCOffsetMinutes)
	require.Equal(t, 600, *st.RouterUTCOffsetMinutes)

	writeRouterTimeFixture(t, src.OpenWRTConfig, "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	st = d.Status(t.Context())
	require.Equal(t, "Europe/Berlin", st.RouterTimezone)
	require.NotNil(t, st.RouterUTCOffsetMinutes)
	require.Equal(t, 60, *st.RouterUTCOffsetMinutes)

	writeRouterTimeFixture(t, src.OpenWRTConfig, "package system\nconfig system\n\toption zonename 'Asia/Tokyo'\n\toption timezone 'JST-9'\n")
	st = d.Status(t.Context())
	require.Equal(t, "Asia/Tokyo", st.RouterTimezone)
	require.NotNil(t, st.RouterUTCOffsetMinutes)
	require.Equal(t, 540, *st.RouterUTCOffsetMinutes)
}

func TestStatusHandBuiltDaemonOmitsRouterTimezone(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	st := d.Status(t.Context())
	require.Empty(t, st.RouterTimezone)
	require.Nil(t, st.RouterUTCOffsetMinutes)
}

func TestDaemonConstructorInstallsRouterTimeResolver(t *testing.T) {
	d := New(Options{})
	require.NotNil(t, d.routerTime, "constructor did not install a router timezone resolver")
}

func assertStatusTimezoneFixture(t *testing.T, d *Daemon, fixturePath string) {
	t.Helper()
	fixture, err := os.ReadFile(fixturePath)
	require.NoError(t, err)
	var want map[string]any
	require.NoError(t, json.Unmarshal(fixture, &want))
	raw, err := json.Marshal(d.Status(t.Context()))
	require.NoError(t, err)
	var statusFields map[string]any
	require.NoError(t, json.Unmarshal(raw, &statusFields))
	got := map[string]any{}
	for _, key := range []string{"router_timezone", "router_dst", "router_offset_intervals", "router_utc_offset_minutes"} {
		if value, ok := statusFields[key]; ok {
			got[key] = value
		}
	}
	require.Equal(t, want, got, "serialized daemon.Status timezone fields")
}

// readZoneinfoTestData reads Go's portable zoneinfo.zip test data, never host
// zone files or live sources.
func readZoneinfoTestData(t *testing.T, name string) []byte {
	t.Helper()
	out, err := exec.Command("go", "env", "GOROOT").Output()
	require.NoError(t, err, "locate Go GOROOT")
	path := filepath.Join(strings.TrimSpace(string(out)), "lib", "time", "zoneinfo.zip")
	archive, err := zip.OpenReader(path)
	require.NoError(t, err, "open Go zoneinfo test data")
	defer archive.Close()
	for _, file := range archive.File {
		if file.Name != name {
			continue
		}
		reader, err := file.Open()
		require.NoError(t, err)
		defer reader.Close()
		data, err := io.ReadAll(io.LimitReader(reader, 1<<20))
		require.NoError(t, err)
		return data
	}
	require.FailNowf(t, "zoneinfo entry not found", "zoneinfo entry %q not found in %s", name, path)
	return nil
}

func offsetAt(intervals []routertime.OffsetInterval, instant time.Time, fallback int) int {
	for _, interval := range intervals {
		if interval.From <= instant.Unix() && instant.Unix() < interval.Until {
			return interval.Minutes
		}
	}
	return fallback
}

func TestStatusBerlinDecemberMatchesSharedTimezoneFixture(t *testing.T) {
	berlin := readZoneinfoTestData(t, "Europe/Berlin")
	root := t.TempDir()
	src := routerTimeSourcesForTest(root)
	// An ordinary regular-file copy, with no UCI, TZ file, symlink, or
	// /etc/timezone metadata naming the zone.
	writeRouterTimeFixture(t, src.Localtime, string(berlin))
	december := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	d := &Daemon{
		cfg: &model.Config{},
		daemonHooks: daemonHooks{
			routerTime: func(time.Time) routertime.Settings {
				return routertime.Resolve(src, december)
			},
		},
	}
	assertStatusTimezoneFixture(t, d, filepath.Join("..", "..", "..", "test", "timezone", "berlin-december-status.json"))

	// Reverse direction: a July 2026 snapshot is +120 and contains a
	// 60-minute winter interval covering December 18, 2026 12:00Z.
	summer := time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC)
	summerStatus := (&Daemon{
		cfg: &model.Config{},
		daemonHooks: daemonHooks{
			routerTime: func(time.Time) routertime.Settings {
				return routertime.Resolve(src, summer)
			},
		},
	}).Status(t.Context())
	require.NotNil(t, summerStatus.RouterUTCOffsetMinutes)
	require.Equal(t, 120, *summerStatus.RouterUTCOffsetMinutes, "July 2026 offset")
	winterEvent := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	require.Equal(t, 60, offsetAt(summerStatus.RouterOffsetIntervals, winterEvent, *summerStatus.RouterUTCOffsetMinutes),
		"July 2026 snapshot offset at December 2026; intervals = %+v", summerStatus.RouterOffsetIntervals)
}

func withoutTZifFooter(data []byte) []byte {
	last := bytes.LastIndexByte(data, '\n')
	if last < 0 {
		return data
	}
	prev := bytes.LastIndexByte(data[:last], '\n')
	if prev < 0 {
		return data[:last]
	}
	return data[:prev]
}

func withTZifFooter(data []byte, footer string) []byte {
	body := append([]byte(nil), withoutTZifFooter(data)...)
	if footer == "" {
		return body
	}
	body = append(body, '\n')
	body = append(body, footer...)
	body = append(body, '\n')
	return body
}

func assertBrokenFooterOmitted(t *testing.T, data []byte, instant time.Time) {
	t.Helper()
	root := t.TempDir()
	src := routerTimeSourcesForTest(root)
	writeRouterTimeFixture(t, src.Localtime, string(data))
	d := &Daemon{
		cfg: &model.Config{},
		daemonHooks: daemonHooks{
			routerTime: func(time.Time) routertime.Settings {
				return routertime.Resolve(src, instant)
			},
		},
	}
	st := d.Status(t.Context())
	require.Nil(t, st.RouterUTCOffsetMinutes, "broken footer status should omit untrustworthy tail setting")
	require.Nil(t, st.RouterDST)
	require.Empty(t, st.RouterOffsetIntervals)
}

func TestStatusBerlinBrokenFooterIsOmitted(t *testing.T) {
	berlin := readZoneinfoTestData(t, "Europe/Berlin")
	stripped := withoutTZifFooter(berlin)
	corrupted := withTZifFooter(berlin, "not-a-tz")
	december := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	location, err := time.LoadLocationFromTZData("test", stripped)
	require.NoError(t, err)
	local := december.In(location)
	if _, end := local.ZoneBounds(); !local.IsDST() || !end.IsZero() {
		t.Skip("installed Go zoneinfo Europe/Berlin is not slim; synthetic test covers unbounded final DST")
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "stripped footer", data: stripped},
		{name: "corrupted footer", data: corrupted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBrokenFooterOmitted(t, tc.data, december)
		})
	}
}

func TestStatusLondonBrokenFooterStandardTailIsOmitted(t *testing.T) {
	london := readZoneinfoTestData(t, "Europe/London")
	stripped := withoutTZifFooter(london)
	corrupted := withTZifFooter(london, "not-a-tz")
	december := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	location, err := time.LoadLocationFromTZData("test", stripped)
	require.NoError(t, err)
	local := december.In(location)
	if _, end := local.ZoneBounds(); local.IsDST() || !end.IsZero() {
		t.Skip("installed Go zoneinfo Europe/London is not slim standard tail; synthetic test covers")
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{name: "stripped footer", data: stripped},
		{name: "corrupted footer", data: corrupted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertBrokenFooterOmitted(t, tc.data, december)
		})
	}
}

func TestStatusBerlinDecember2027IncludesLeapYearJulyOffsets(t *testing.T) {
	berlin := readZoneinfoTestData(t, "Europe/Berlin")
	root := t.TempDir()
	src := routerTimeSourcesForTest(root)
	writeRouterTimeFixture(t, src.Localtime, string(berlin))
	december := time.Date(2027, time.December, 18, 12, 0, 0, 0, time.UTC)
	d := &Daemon{
		cfg: &model.Config{},
		daemonHooks: daemonHooks{
			routerTime: func(time.Time) routertime.Settings {
				return routertime.Resolve(src, december)
			},
		},
	}
	st := d.Status(t.Context())
	require.NotNil(t, st.RouterUTCOffsetMinutes)
	require.Equal(t, 60, *st.RouterUTCOffsetMinutes, "December 2027 offset")
	for _, july := range []time.Time{
		time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC),
		time.Date(2027, time.July, 18, 12, 0, 0, 0, time.UTC),
		time.Date(2028, time.July, 18, 12, 0, 0, 0, time.UTC),
	} {
		require.Equal(t, 120, offsetAt(st.RouterOffsetIntervals, july, *st.RouterUTCOffsetMinutes),
			"July %d event offset; intervals = %+v", july.Year(), st.RouterOffsetIntervals)
	}
}

func TestStatusCETSummerMatchesSharedTimezoneFixture(t *testing.T) {
	root := t.TempDir()
	src := routerTimeSourcesForTest(root)
	writeRouterTimeFixture(t, src.OpenWRTConfig, "package system\nconfig system\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	summer := time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC)
	d := &Daemon{
		cfg: &model.Config{},
		daemonHooks: daemonHooks{
			routerTime: func(time.Time) routertime.Settings {
				return routertime.Resolve(src, summer)
			},
		},
	}
	assertStatusTimezoneFixture(t, d, filepath.Join("..", "..", "..", "test", "timezone", "cet-status.json"))
}

func TestStatusRouterTimezoneJSONFields(t *testing.T) {
	offset := 600
	raw, err := json.Marshal(Status{RouterTimezone: "Australia/Sydney", RouterUTCOffsetMinutes: &offset})
	require.NoError(t, err)
	require.Contains(t, string(raw), `"router_timezone":"Australia/Sydney"`)
	require.Contains(t, string(raw), `"router_utc_offset_minutes":600`)
	raw, err = json.Marshal(Status{})
	require.NoError(t, err)
	require.NotContains(t, string(raw), "router_timezone")
	require.NotContains(t, string(raw), "router_utc_offset_minutes")
	require.NotContains(t, string(raw), "router_dst")
	require.NotContains(t, string(raw), "router_offset_intervals")
}
