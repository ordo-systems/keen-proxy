package daemon

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/platform/routertime"
)

func writeRouterTimeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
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
	if seenNow.IsZero() || seenNow.Before(before) || seenNow.After(after) {
		t.Fatalf("resolver instant = %v, want current instant within [%v, %v]", seenNow, before, after)
	}
	if st.RouterTimezone != "" || st.RouterUTCOffsetMinutes == nil || *st.RouterUTCOffsetMinutes != 180 {
		t.Fatalf("POSIX status = %+v, want UTC offset 180 without named zone", st.RouterTimezone)
	}
	if !st.Started.Equal(started) {
		t.Fatalf("status changed started instant: %v, want %v", st.Started, started)
	}

	writeRouterTimeFixture(t, src.TZFiles[0], "VLAT-10\n")
	st = d.Status(t.Context())
	if st.RouterTimezone != "" || st.RouterUTCOffsetMinutes == nil || *st.RouterUTCOffsetMinutes != 600 {
		t.Fatalf("refreshed POSIX status offset = %v, want 600", st.RouterUTCOffsetMinutes)
	}

	writeRouterTimeFixture(t, src.OpenWRTConfig, "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	st = d.Status(t.Context())
	if st.RouterTimezone != "Europe/Berlin" || st.RouterUTCOffsetMinutes == nil || *st.RouterUTCOffsetMinutes != 60 {
		t.Fatalf("named status = %q offset %v, want Europe/Berlin with 60-minute fallback", st.RouterTimezone, st.RouterUTCOffsetMinutes)
	}

	writeRouterTimeFixture(t, src.OpenWRTConfig, "package system\nconfig system\n\toption zonename 'Asia/Tokyo'\n\toption timezone 'JST-9'\n")
	st = d.Status(t.Context())
	if st.RouterTimezone != "Asia/Tokyo" || st.RouterUTCOffsetMinutes == nil || *st.RouterUTCOffsetMinutes != 540 {
		t.Fatalf("refreshed named timezone = %q offset %v, want Asia/Tokyo with fallback 540", st.RouterTimezone, st.RouterUTCOffsetMinutes)
	}
}

func TestStatusHandBuiltDaemonOmitsRouterTimezone(t *testing.T) {
	d := &Daemon{cfg: &model.Config{}}
	st := d.Status(t.Context())
	if st.RouterTimezone != "" || st.RouterUTCOffsetMinutes != nil {
		t.Fatalf("hand-built daemon status touched router timezone: %q %v", st.RouterTimezone, st.RouterUTCOffsetMinutes)
	}
}

func TestDaemonConstructorInstallsRouterTimeResolver(t *testing.T) {
	d := New(Options{})
	if d.routerTime == nil {
		t.Fatal("constructor did not install a router timezone resolver")
	}
}

func assertStatusTimezoneFixture(t *testing.T, d *Daemon, fixturePath string) {
	t.Helper()
	fixture, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal(fixture, &want); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(d.Status(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	var statusFields map[string]any
	if err := json.Unmarshal(raw, &statusFields); err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, key := range []string{"router_timezone", "router_dst", "router_offset_intervals", "router_utc_offset_minutes"} {
		if value, ok := statusFields[key]; ok {
			got[key] = value
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("serialized daemon.Status timezone fields = %#v, want shared fixture %#v", got, want)
	}
}

// readZoneinfoTestData reads Go's portable zoneinfo.zip test data, never host
// zone files or live sources.
func readZoneinfoTestData(t *testing.T, name string) []byte {
	t.Helper()
	path := filepath.Join(runtime.GOROOT(), "lib", "time", "zoneinfo.zip")
	archive, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("open Go zoneinfo test data: %v", err)
	}
	defer archive.Close()
	for _, file := range archive.File {
		if file.Name != name {
			continue
		}
		reader, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		data, err := io.ReadAll(io.LimitReader(reader, 1<<20))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	t.Fatalf("zoneinfo entry %q not found in %s", name, path)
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
	if summerStatus.RouterUTCOffsetMinutes == nil || *summerStatus.RouterUTCOffsetMinutes != 120 {
		t.Fatalf("July 2026 offset = %v, want 120", summerStatus.RouterUTCOffsetMinutes)
	}
	winterEvent := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	if got := offsetAt(summerStatus.RouterOffsetIntervals, winterEvent, *summerStatus.RouterUTCOffsetMinutes); got != 60 {
		t.Fatalf("July 2026 snapshot offset at December 2026 = %d, want 60; intervals = %+v", got, summerStatus.RouterOffsetIntervals)
	}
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
	if st.RouterUTCOffsetMinutes != nil || st.RouterDST != nil || len(st.RouterOffsetIntervals) != 0 {
		t.Fatalf("broken footer status = %+v, want untrustworthy tail setting omitted", st)
	}
}

func TestStatusBerlinBrokenFooterIsOmitted(t *testing.T) {
	berlin := readZoneinfoTestData(t, "Europe/Berlin")
	stripped := withoutTZifFooter(berlin)
	corrupted := withTZifFooter(berlin, "not-a-tz")
	december := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	location, err := time.LoadLocationFromTZData("test", stripped)
	if err != nil {
		t.Fatal(err)
	}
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
	if err != nil {
		t.Fatal(err)
	}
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
	if st.RouterUTCOffsetMinutes == nil || *st.RouterUTCOffsetMinutes != 60 {
		t.Fatalf("December 2027 offset = %v, want 60", st.RouterUTCOffsetMinutes)
	}
	for _, july := range []time.Time{
		time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC),
		time.Date(2027, time.July, 18, 12, 0, 0, 0, time.UTC),
		time.Date(2028, time.July, 18, 12, 0, 0, 0, time.UTC),
	} {
		if got := offsetAt(st.RouterOffsetIntervals, july, *st.RouterUTCOffsetMinutes); got != 120 {
			t.Fatalf("July %d event offset = %d, want 120; intervals = %+v", july.Year(), got, st.RouterOffsetIntervals)
		}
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
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"router_timezone":"Australia/Sydney"`) ||
		!strings.Contains(string(raw), `"router_utc_offset_minutes":600`) {
		t.Fatalf("status JSON = %s, want router timezone fields", raw)
	}
	raw, err = json.Marshal(Status{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "router_timezone") || strings.Contains(string(raw), "router_utc_offset_minutes") ||
		strings.Contains(string(raw), "router_dst") || strings.Contains(string(raw), "router_offset_intervals") {
		t.Fatalf("unknown timezone must be omitted: %s", raw)
	}
}
