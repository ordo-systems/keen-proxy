package daemon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ordo-systems/keen-proxy/internal/model"
	"github.com/ordo-systems/keen-proxy/internal/routertime"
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
		routerTime: func(now time.Time) routertime.Settings {
			seenNow = now
			return routertime.Resolve(src, fixedNow)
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

func TestStatusCETSummerMatchesSharedTimezoneFixture(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("..", "..", "test", "timezone", "cet-status.json"))
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal(fixture, &want); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	src := routerTimeSourcesForTest(root)
	writeRouterTimeFixture(t, src.OpenWRTConfig, "package system\nconfig system\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	summer := time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC)
	d := &Daemon{cfg: &model.Config{}, routerTime: func(time.Time) routertime.Settings {
		return routertime.Resolve(src, summer)
	}}
	raw, err := json.Marshal(d.Status(t.Context()))
	if err != nil {
		t.Fatal(err)
	}
	var statusFields map[string]any
	if err := json.Unmarshal(raw, &statusFields); err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, key := range []string{"router_timezone", "router_dst", "router_utc_offset_minutes"} {
		if value, ok := statusFields[key]; ok {
			got[key] = value
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("serialized daemon.Status timezone fields = %#v, want shared fixture %#v", got, want)
	}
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
		strings.Contains(string(raw), "router_dst") {
		t.Fatalf("unknown timezone must be omitted: %s", raw)
	}
}
