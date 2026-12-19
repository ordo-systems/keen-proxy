package routertime

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testFixtures struct {
	sources Sources
	varTZ   string
	etcTZ   string
	optTZ   string
}

func newTestFixtures(t *testing.T) testFixtures {
	t.Helper()
	root := t.TempDir()
	return testFixtures{
		sources: Sources{
			OpenWRTConfig: filepath.Join(root, "etc/config/system"),
			TZFiles:       []string{filepath.Join(root, "var/TZ"), filepath.Join(root, "etc/TZ"), filepath.Join(root, "opt/etc/TZ")},
			Localtime:     filepath.Join(root, "etc/localtime"),
			TimezoneFile:  filepath.Join(root, "etc/timezone"),
		},
		varTZ: filepath.Join(root, "var/TZ"),
		etcTZ: filepath.Join(root, "etc/TZ"),
		optTZ: filepath.Join(root, "opt/etc/TZ"),
	}
}

func (f testFixtures) localtime() string              { return f.sources.Localtime }
func (f testFixtures) timezone() string               { return f.sources.TimezoneFile }
func (f testFixtures) openWRT() string                { return f.sources.OpenWRTConfig }
func (f testFixtures) resolve(now time.Time) Settings { return Resolve(f.sources, now) }

func writeSource(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func symlinkSource(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func noZoneDatabase(string) (*time.Location, error) { return nil, os.ErrNotExist }

func stubLoadLocation(t *testing.T, lookup func(string) (*time.Location, error)) {
	t.Helper()
	previous := loadLocation
	loadLocation = lookup
	t.Cleanup(func() { loadLocation = previous })
}

func requireOffset(t *testing.T, got Settings, want int) {
	t.Helper()
	if got.Timezone != "" || got.UTCOffsetMinutes == nil || *got.UTCOffsetMinutes != want {
		t.Fatalf("settings = %+v, want UTC offset %d minutes and no named zone", got, want)
	}
}

func requireNamed(t *testing.T, got Settings, want string) {
	t.Helper()
	if got.Timezone != want || got.UTCOffsetMinutes != nil {
		t.Fatalf("settings = %+v, want named zone %q and no offset", got, want)
	}
}

func requireNamedWithOffset(t *testing.T, got Settings, want string, minutes int) {
	t.Helper()
	if got.Timezone != want || got.UTCOffsetMinutes == nil || *got.UTCOffsetMinutes != minutes {
		t.Fatalf("settings = %+v, want named zone %q with UTC offset %d minutes", got, want, minutes)
	}
}

// minimalTZif builds a bounded synthetic TZif v2 file whose binary transitions
// cover the current era and whose footer text can differ from the actual zone.
func minimalTZif(offsetSeconds int32, abbreviation, footer string) []byte {
	transitions := []int64{
		time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC).Unix(),
		time.Date(2035, time.January, 1, 0, 0, 0, 0, time.UTC).Unix(),
	}
	return syntheticTZif(transitions, []byte{0, 0}, []int32{offsetSeconds}, []bool{false}, abbreviation, footer)
}

func syntheticTZif(transitions []int64, indices []byte, offsets []int32, isDST []bool, abbreviation, footer string) []byte {
	var buf bytes.Buffer
	write := func(value any) {
		if err := binary.Write(&buf, binary.BigEndian, value); err != nil {
			panic(err)
		}
	}
	writeHeader := func() {
		buf.WriteString("TZif")
		buf.WriteByte('2')
		buf.Write(make([]byte, 15))
		counts := []uint32{0, 0, 0, uint32(len(transitions)), uint32(len(offsets)), uint32(len(abbreviation) + 1)}
		for _, count := range counts {
			write(count)
		}
	}
	writeBlock := func(wide bool) {
		writeHeader()
		for _, at := range transitions {
			if wide {
				write(at)
			} else {
				write(int32(at))
			}
		}
		buf.Write(indices)
		for i := range offsets {
			write(offsets[i])
			if isDST[i] {
				buf.WriteByte(1)
			} else {
				buf.WriteByte(0)
			}
			buf.WriteByte(0)
		}
		buf.WriteString(abbreviation)
		buf.WriteByte(0)
	}
	writeBlock(false)
	writeBlock(true)
	if footer != "" {
		buf.WriteByte('\n')
		buf.WriteString(footer)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func TestResolveNamedZoneFromOpenWRTConfig(t *testing.T) {
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		body string
		want string
	}{
		{
			name: "single quoted system options ignore other sections",
			body: `package system

config system
	option hostname 'router'
	option zonename 'Asia/Singapore'

config timeserver 'ntp'
	option zonename 'America/New_York'
`,
			want: "Asia/Singapore",
		},
		{
			name: "double quoted and inline comments",
			body: `package system
config system
	option zonename "Europe/Berlin" # configured by LuCI
`,
			want: "Europe/Berlin",
		},
		{
			name: "named options split across whitespace",
			body: "package system\nconfig system\n\toption   zonename\t'America/New_York'\n",
			want: "America/New_York",
		},
		{
			name: "bare UTC name",
			body: "package system\nconfig system\n\toption zonename 'UTC'\n",
			want: "UTC",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stubLoadLocation(t, noZoneDatabase)
			f := newTestFixtures(t)
			writeSource(t, f.openWRT(), tc.body)
			requireNamed(t, f.resolve(at), tc.want)
		})
	}
}

func TestResolveOpenWRTNamedAndNumericFallbackTogether(t *testing.T) {
	winter := time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC)
	summer := time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC)
	stubLoadLocation(t, noZoneDatabase)
	f := newTestFixtures(t)
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	winterSettings := f.resolve(winter)
	requireNamedWithOffset(t, winterSettings, "Europe/Berlin", 60)
	requireNamedWithOffset(t, f.resolve(summer), "Europe/Berlin", 120)
	if winterSettings.DST == nil {
		t.Fatal("named zone with configured POSIX timezone lost DST rules")
	}

	// Canonical syntax is handed to the browser to validate. A configured
	// numeric fallback is sent alongside it so an unknown name still renders.
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Europe/Bogus'\n\toption timezone '<+10>-10'\n")
	requireNamedWithOffset(t, f.resolve(winter), "Europe/Bogus", 600)

	// Invalid or bare arbitrary names are not exposed as named zones; their
	// explicit numeric fallback remains authoritative.
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Nowhere'\n\toption timezone '<+10>-10'\n")
	requireOffset(t, f.resolve(winter), 600)
}

func TestResolveNamedZoneNumericFallbackFromZoneDatabase(t *testing.T) {
	at := time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC)
	t.Run("loads matching offset for named zone", func(t *testing.T) {
		stubLoadLocation(t, func(name string) (*time.Location, error) {
			if name != "Australia/Sydney" {
				return nil, os.ErrNotExist
			}
			return time.FixedZone("Australia/Sydney", 11*3600), nil
		})
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Australia/Sydney'\n")
		// Conflicting lower-authority sources must not supply the fallback.
		writeSource(t, f.varTZ, "MSK-3\n")
		writeSource(t, f.optTZ, "UCT-8\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireNamedWithOffset(t, f.resolve(at), "Australia/Sydney", 660)
	})
	t.Run("named zone uses local offset instead of conflicting configured POSIX", func(t *testing.T) {
		stubLoadLocation(t, func(name string) (*time.Location, error) {
			if name != "Europe/Berlin" {
				return nil, os.ErrNotExist
			}
			return time.FixedZone("Europe/Berlin", 3600), nil
		})
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n\toption timezone 'CST-8'\n")
		requireNamedWithOffset(t, f.resolve(at), "Europe/Berlin", 60)
	})
	t.Run("authoritative zone omits conflicting configured POSIX DST", func(t *testing.T) {
		stubLoadLocation(t, func(name string) (*time.Location, error) {
			if name != "Europe/Berlin" {
				return nil, os.ErrNotExist
			}
			return time.FixedZone("Europe/Berlin", 3600), nil
		})
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n\toption timezone 'EST5EDT,M3.2.0,M11.1.0'\n")
		got := f.resolve(at)
		requireNamedWithOffset(t, got, "Europe/Berlin", 60)
		if got.DST != nil {
			t.Fatalf("conflicting configured DST attached to authoritative zone: %+v", got.DST)
		}
	})
	t.Run("generic timezone file derives numeric fallback", func(t *testing.T) {
		stubLoadLocation(t, func(name string) (*time.Location, error) {
			if name != "Australia/Sydney" {
				return nil, os.ErrNotExist
			}
			return time.FixedZone("Australia/Sydney", 10*3600), nil
		})
		f := newTestFixtures(t)
		writeSource(t, f.timezone(), "Australia/Sydney\n")
		requireNamedWithOffset(t, f.resolve(at), "Australia/Sydney", 600)
	})
	t.Run("single-segment IANA alias resolves through local database", func(t *testing.T) {
		stubLoadLocation(t, func(name string) (*time.Location, error) {
			if name != "Cuba" {
				return nil, os.ErrNotExist
			}
			return time.FixedZone("CST", -5*3600), nil
		})
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Cuba'\n")
		requireNamedWithOffset(t, f.resolve(at), "Cuba", -300)
	})
	t.Run("Local is never accepted as a zone", func(t *testing.T) {
		stubLoadLocation(t, func(string) (*time.Location, error) {
			return time.Local, nil
		})
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Local'\n\toption timezone 'MSK-3'\n")
		requireOffset(t, f.resolve(at), 180)
	})
}

func TestResolveOpenWRTPOSIXFallback(t *testing.T) {
	at := time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		body string
		want int
	}{
		{
			name: "fixed offset",
			body: "package system\nconfig system\n\toption timezone 'CST-8'\n\toption zonename ''\n",
			want: 480,
		},
		{
			name: "invalid named zone falls back to POSIX",
			body: "package system\nconfig system\n\toption timezone '<+10>-10'\n\toption zonename 'bad/../zone'\n",
			want: 600,
		},
		{
			name: "unknown area falls back to POSIX",
			body: "package system\nconfig system\n\toption timezone '<+10>-10'\n\toption zonename 'Invalid/Zone'\n",
			want: 600,
		},
		{
			name: "winter daylight saving rule",
			body: "package system\nconfig system\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n",
			want: 60,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixtures(t)
			writeSource(t, f.openWRT(), tc.body)
			requireOffset(t, f.resolve(at), tc.want)
		})
	}
}

func TestResolveOpenWRTPOSIXUsesCurrentDaylightSaving(t *testing.T) {
	f := newTestFixtures(t)
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	requireOffset(t, f.resolve(time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC)), 60)
	requireOffset(t, f.resolve(time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC)), 120)
}

func TestResolveKeeneticAndEntwareTZFiles(t *testing.T) {
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		files map[string]string
		want  int
	}{
		{name: "MSK on var TZ", files: map[string]string{"var": "MSK-3\n"}, want: 180},
		{name: "VLAT on etc TZ fallback", files: map[string]string{"etc": "VLAT-10\n"}, want: 600},
		{name: "var TZ wins over etc TZ", files: map[string]string{"var": "VLAT-10\n", "etc": "MSK-3\n"}, want: 600},
		{name: "invalid var TZ falls through to etc TZ", files: map[string]string{"var": "garbage\n", "etc": "VLAT-10\n"}, want: 600},
		{name: "quoted positive offset", files: map[string]string{"var": "<+10>-10\n"}, want: 600},
		{name: "quoted positive offset with zero minutes", files: map[string]string{"var": "<+06>-6\n"}, want: 360},
		{name: "opt etc TZ", files: map[string]string{"opt": "UCT-8\n"}, want: 480},
		{name: "negative offset", files: map[string]string{"var": "EST5\n"}, want: -300},
		{name: "text last line", files: map[string]string{"var": "comment\nVLAT-10\n"}, want: 600},
		{name: "UTC abbreviation", files: map[string]string{"var": "UTC\n"}, want: 0},
		{name: "GMT0", files: map[string]string{"var": "GMT0\n"}, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixtures(t)
			for key, content := range tc.files {
				switch key {
				case "var":
					writeSource(t, f.varTZ, content)
				case "etc":
					writeSource(t, f.etcTZ, content)
				case "opt":
					writeSource(t, f.optTZ, content)
				}
			}
			requireOffset(t, f.resolve(at), tc.want)
		})
	}
}

func TestResolveAuthorityOrderBeatsConflictingSources(t *testing.T) {
	at := time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC)
	t.Run("stale generic UTC does not override router var TZ", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, "VLAT-10\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireOffset(t, f.resolve(at), 600)
	})
	t.Run("var TZ beats etc TZ and Entware and generic metadata", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, "VLAT-10\n")
		writeSource(t, f.etcTZ, "MSK-3\n")
		writeSource(t, f.optTZ, "UCT-8\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireOffset(t, f.resolve(at), 600)
	})
	t.Run("etc TZ beats Entware and generic metadata", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.etcTZ, "VLAT-10\n")
		writeSource(t, f.optTZ, "MSK-3\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireOffset(t, f.resolve(at), 600)
	})
	t.Run("Entware TZ beats generic metadata", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.optTZ, "UCT-8\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireOffset(t, f.resolve(at), 480)
	})
	t.Run("UCI POSIX beats stale generic UTC", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption timezone 'CST-8'\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireOffset(t, f.resolve(at), 480)
	})
	t.Run("UCI name and numeric fallback beat router and generic conflicts", func(t *testing.T) {
		stubLoadLocation(t, noZoneDatabase)
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
		writeSource(t, f.varTZ, "VLAT-10\n")
		writeSource(t, f.optTZ, "MSK-3\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireNamedWithOffset(t, f.resolve(at), "Europe/Berlin", 60)
	})
	t.Run("named zone omits unrelated fallback without local database", func(t *testing.T) {
		stubLoadLocation(t, noZoneDatabase)
		f := newTestFixtures(t)
		writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n")
		writeSource(t, f.varTZ, "VLAT-10\n")
		writeSource(t, f.optTZ, "MSK-3\n")
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "UTC\n")
		requireNamed(t, f.resolve(at), "Europe/Berlin")
	})
}

func TestResolveNamedZoneFromSymlinkAndTimezoneFile(t *testing.T) {
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	t.Run("localtime symlink to zoneinfo", func(t *testing.T) {
		stubLoadLocation(t, noZoneDatabase)
		f := newTestFixtures(t)
		symlinkSource(t, "/opt/share/zoneinfo/Europe/Moscow", f.localtime())
		requireNamed(t, f.resolve(at), "Europe/Moscow")
	})
	t.Run("TZ symlink chain to zoneinfo", func(t *testing.T) {
		stubLoadLocation(t, noZoneDatabase)
		f := newTestFixtures(t)
		symlinkSource(t, "../tmp/TZ", f.etcTZ)
		symlinkSource(t, "/opt/share/zoneinfo/Asia/Tokyo", filepath.Join(filepath.Dir(filepath.Dir(f.etcTZ)), "tmp/TZ"))
		requireNamed(t, f.resolve(at), "Asia/Tokyo")
	})
	t.Run("etc timezone file", func(t *testing.T) {
		stubLoadLocation(t, noZoneDatabase)
		f := newTestFixtures(t)
		writeSource(t, f.timezone(), "America/New_York\n")
		requireNamed(t, f.resolve(at), "America/New_York")
	})
	t.Run("generic localtime link with local database fallback", func(t *testing.T) {
		f := newTestFixtures(t)
		symlinkSource(t, "/usr/share/zoneinfo/UTC", f.localtime())
		writeSource(t, f.timezone(), "America/New_York\n")
		requireNamedWithOffset(t, f.resolve(at), "UTC", 0)
	})
	t.Run("zoneinfo link text POSIX supplies matching fallback", func(t *testing.T) {
		stubLoadLocation(t, noZoneDatabase)
		f := newTestFixtures(t)
		target := filepath.Join(t.TempDir(), "share/zoneinfo/Europe/Berlin")
		writeSource(t, target, "CET-1CEST,M3.5.0,M10.5.0/3\n")
		symlinkSource(t, target, f.localtime())
		requireNamedWithOffset(t, f.resolve(at), "Europe/Berlin", 60)
	})
	t.Run("invalid symlink target does not hide fallback", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, "MSK-3\n")
		symlinkSource(t, "/usr/share/zoneinfo/Europe/../Berlin", f.localtime())
		requireOffset(t, f.resolve(at), 180)
	})
}

func TestResolvePOSIXDaylightSavingAndFractionalOffsets(t *testing.T) {
	cases := []struct {
		name string
		tz   string
		inst time.Time
		want int
	}{
		{"CET winter", "CET-1CEST,M3.5.0,M10.5.0/3", time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC), 60},
		{"CET summer", "CET-1CEST,M3.5.0,M10.5.0/3", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), 120},
		{"Sydney summer", "AEST-10AEDT,M10.1.0,M4.1.0/3", time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC), 660},
		{"Sydney winter", "AEST-10AEDT,M10.1.0,M4.1.0/3", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), 600},
		{"US winter", "EST5EDT,M3.2.0,M11.1.0", time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC), -300},
		{"US summer", "EST5EDT,M3.2.0,M11.1.0", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), -240},
		{"Newfoundland fractional winter", "NST3:30NDT,M3.2.0,M11.1.0", time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC), -210},
		{"Newfoundland fractional summer", "NST3:30NDT,M3.2.0,M11.1.0", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), -150},
		{"India fractional", "IST-5:30", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), 330},
		{"compact hhmm", "UTC-1030", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), 630},
		{"Lord Howe half-hour DST summer", "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0", time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC), 660},
		{"Lord Howe half-hour DST winter", "<+1030>-10:30<+11>-11,M10.1.0,M4.1.0", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), 630},
		{"default US rules winter", "EST5EDT", time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC), -300},
		{"default US rules summer", "EST5EDT", time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC), -240},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newTestFixtures(t)
			writeSource(t, f.openWRT(), "package system\nconfig system\n\toption timezone '"+tc.tz+"'\n")
			requireOffset(t, f.resolve(tc.inst), tc.want)
		})
	}
}

func TestResolvePOSIXRuleTransitions(t *testing.T) {
	f := newTestFixtures(t)
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	// The spring rule M3.5.0 defaults to 02:00 local standard time, which is
	// 01:00 UTC while the standard offset is +1 (last Sunday of March).
	before := f.resolve(time.Date(2026, time.March, 29, 0, 59, 59, 0, time.UTC))
	requireOffset(t, before, 60)
	after := f.resolve(time.Date(2026, time.March, 29, 1, 0, 0, 0, time.UTC))
	requireOffset(t, after, 120)
	if before.DST == nil || after.DST == nil || *before.DST != *after.DST {
		t.Fatalf("CET DST rules changed across transition: before=%+v after=%+v", before.DST, after.DST)
	}
	// The autumn transition is 03:00 DST wall time: 2026-10-25T01:00Z.
	requireOffset(t, f.resolve(time.Date(2026, time.October, 25, 0, 59, 59, 0, time.UTC)), 120)
	requireOffset(t, f.resolve(time.Date(2026, time.October, 25, 1, 0, 0, 0, time.UTC)), 60)
}

func TestResolvePOSIXYearBoundaryAndZeroBasedRules(t *testing.T) {
	f := newTestFixtures(t)
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption timezone 'STD0DST,365/2,90/2'\n")
	before := f.resolve(time.Date(2027, time.January, 1, 0, 30, 0, 0, time.UTC))
	requireOffset(t, before, 0)
	if before.DST == nil {
		t.Fatal("year-boundary POSIX DST rules were not returned")
	}
	want := DST{
		StandardMinutes: 0, DaylightMinutes: 60,
		Start: DSTRule{Kind: "N", Day: 365, Seconds: 7200},
		End:   DSTRule{Kind: "N", Day: 90, Seconds: 7200},
	}
	if *before.DST != want {
		t.Fatalf("DST rules = %+v, want %+v", *before.DST, want)
	}
	raw, err := json.Marshal(before.DST)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"start":{"kind":"N","day":365,"month":0,"week":0,"weekday":0,"seconds":7200}`,
		`"end":{"kind":"N","day":90,"month":0,"week":0,"weekday":0,"seconds":7200}`,
	} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("DST JSON = %s, missing %s", raw, field)
		}
	}
	requireOffset(t, f.resolve(time.Date(2027, time.January, 1, 2, 0, 0, 0, time.UTC)), 60)
	requireOffset(t, f.resolve(time.Date(2027, time.January, 1, 3, 0, 0, 0, time.UTC)), 60)
}

func TestResolvePOSIXEqualTransitionTimesChooseStandard(t *testing.T) {
	f := newTestFixtures(t)
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption timezone 'STD0DST,0/2,0/3'\n")
	for _, instant := range []time.Time{
		time.Date(2026, time.January, 1, 2, 0, 0, 0, time.UTC),
		time.Date(2026, time.January, 1, 3, 0, 0, 0, time.UTC),
		time.Date(2026, time.July, 1, 0, 0, 0, 0, time.UTC),
	} {
		got := f.resolve(instant)
		requireOffset(t, got, 0)
		if got.DST == nil {
			t.Fatalf("tie at %v did not return POSIX DST rules", instant)
		}
	}
}

func TestResolveUnknownAndMalformedOmitMetadata(t *testing.T) {
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	malformed := []string{
		"",
		"bad",
		"MSK-99",
		"MSK-3,foo",
		"UTC0060",
		"EST1199",
		"CET-1CEST,M13.1.0,M10.5.0/3",
		"CET-1CEST,M3.5.0,M10.5.0/3junk",
		"CET-1CEST,M3.5.0,M10.5.0/3 extra",
		strings.Repeat("MSK-3", 40),
	}
	for _, value := range malformed {
		t.Run(value, func(t *testing.T) {
			f := newTestFixtures(t)
			writeSource(t, f.openWRT(), "package system\nconfig system\n\toption timezone '"+value+"'\n")
			got := f.resolve(at)
			if got.Timezone != "" || got.UTCOffsetMinutes != nil {
				t.Fatalf("malformed %q produced %+v, want omitted metadata", value, got)
			}
		})
	}
	for _, name := range []string{"Nowhere", "Local", "UTC-8", "Europe/", "/Europe/Berlin", "Europe/../Berlin"} {
		t.Run("bare or malformed name "+name, func(t *testing.T) {
			f := newTestFixtures(t)
			writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename '"+name+"'\n")
			if got := f.resolve(at); got.Timezone != "" || got.UTCOffsetMinutes != nil {
				t.Fatalf("name %q produced %+v, want omitted metadata", name, got)
			}
		})
	}
	t.Run("empty sources", func(t *testing.T) {
		f := newTestFixtures(t)
		if got := f.resolve(at); got.Timezone != "" || got.UTCOffsetMinutes != nil {
			t.Fatalf("empty sources produced %+v", got)
		}
	})
	t.Run("oversized file ignored", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, strings.Repeat("x", 70<<10)+"\nMSK-3\n")
		if got := f.resolve(at); got.Timezone != "" || got.UTCOffsetMinutes != nil {
			t.Fatalf("oversized TZ file produced %+v", got)
		}
	})
}

func TestResolveTZifBinaryUsesActualDataNotFooter(t *testing.T) {
	at := time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC)
	// Actual binary offset is +60 minutes; footer EST5 would produce -300.
	data := string(minimalTZif(3600, "TST", "EST5"))
	t.Run("router TZ file", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, data)
		got := f.resolve(at)
		requireOffset(t, got, 60)
		if got.DST != nil {
			t.Fatalf("TZif binary exposed footer DST rules: %+v", got.DST)
		}
	})
	t.Run("generic localtime", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.localtime(), data)
		got := f.resolve(at)
		requireOffset(t, got, 60)
		if got.DST != nil {
			t.Fatalf("TZif localtime exposed footer DST rules: %+v", got.DST)
		}
	})
	t.Run("named symlink fallback", func(t *testing.T) {
		stubLoadLocation(t, noZoneDatabase)
		f := newTestFixtures(t)
		target := filepath.Join(t.TempDir(), "share/zoneinfo/Europe/Berlin")
		writeSource(t, target, data)
		symlinkSource(t, target, f.varTZ)
		got := f.resolve(at)
		if got.Timezone != "Europe/Berlin" || got.UTCOffsetMinutes == nil || *got.UTCOffsetMinutes != 60 || got.DST != nil {
			t.Fatalf("named TZif settings = %+v, want Europe/Berlin with actual binary offset 60", got)
		}
	})
	t.Run("malformed TZif ignored", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, "TZif2\x00\x01binary\nCET-1CEST,M3.5.0,M10.5.0/3\n")
		if got := f.resolve(at); got.Timezone != "" || got.UTCOffsetMinutes != nil || got.DST != nil {
			t.Fatalf("malformed TZif produced %+v, want omitted settings", got)
		}
	})
	t.Run("unsupported TZif version with printable footer ignored", func(t *testing.T) {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, "TZif9\nCET-1CEST,M3.5.0,M10.5.0/3\n")
		if got := f.resolve(at); got.Timezone != "" || got.UTCOffsetMinutes != nil || got.DST != nil {
			t.Fatalf("unsupported TZif version produced %+v, want omitted settings", got)
		}
	})
}

func TestResolveTZifBinaryFooterVariants(t *testing.T) {
	winter := time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC)
	summer := time.Date(2026, time.July, 18, 12, 0, 0, 0, time.UTC)
	cases := []struct{ name, footer string }{
		{name: "missing footer", footer: ""},
		{name: "bad footer", footer: "not-a-tz"},
		{name: "matching winter footer with summer conflict", footer: "CET-1CEST,M3.5.0,M10.5.0/3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := string(minimalTZif(3600, "TST", tc.footer))
			for _, instant := range []time.Time{winter, summer} {
				f := newTestFixtures(t)
				writeSource(t, f.varTZ, data)
				got := f.resolve(instant)
				requireOffset(t, got, 60)
				if got.DST != nil || len(got.OffsetIntervals) != 0 {
					t.Fatalf("footer %q at %v produced %+v, want authoritative constant +60 only", tc.footer, instant, got)
				}
			}
		})
	}
}

func TestResolveTZifFooterRequiresGoCompatibleSyntax(t *testing.T) {
	transitions := []int64{
		time.Date(2025, time.March, 30, 1, 0, 0, 0, time.UTC).Unix(),
		time.Date(2025, time.October, 26, 1, 0, 0, 0, time.UTC).Unix(),
	}
	now := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	for _, footer := range []string{"UTC", "GMT", "UTC-1030"} {
		t.Run("reject "+footer, func(t *testing.T) {
			data := syntheticTZif(transitions, []byte{1, 0}, []int32{3600, 7200}, []bool{false, true}, "TST", footer)
			location, err := time.LoadLocationFromTZData("test", data)
			if err != nil {
				t.Fatal(err)
			}
			// Go's own TZif parser rejects this footer and keeps the final
			// explicit +60 standard transition.
			if _, seconds := now.In(location).Zone(); seconds != 3600 {
				t.Fatalf("Go Location offset with footer %q = %d, want fallback 3600", footer, seconds)
			}
			f := newTestFixtures(t)
			writeSource(t, f.varTZ, string(data))
			got := f.resolve(now)
			if got.Timezone != "" || got.UTCOffsetMinutes != nil || got.DST != nil || len(got.OffsetIntervals) != 0 {
				t.Fatalf("footer %q produced %+v, want untrustworthy tail omitted", footer, got)
			}
		})
	}
	t.Run("preserve UTC0", func(t *testing.T) {
		data := syntheticTZif(transitions, []byte{1, 0}, []int32{3600, 7200}, []bool{false, true}, "TST", "UTC0")
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, string(data))
		requireOffset(t, f.resolve(now), 0)
	})
}

func TestResolveTZifStandardTailWithoutFooterIsOmitted(t *testing.T) {
	transitions := []int64{
		time.Date(2025, time.March, 30, 1, 0, 0, 0, time.UTC).Unix(),
		time.Date(2025, time.October, 26, 1, 0, 0, 0, time.UTC).Unix(),
	}
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ name, footer string }{
		{name: "missing footer", footer: ""},
		{name: "corrupted footer", footer: "not-a-tz"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := string(syntheticTZif(transitions, []byte{1, 0}, []int32{3600, 7200}, []bool{false, true}, "TST", tc.footer))
			f := newTestFixtures(t)
			writeSource(t, f.varTZ, data)
			got := f.resolve(at)
			if got.Timezone != "" || got.UTCOffsetMinutes != nil || got.DST != nil || len(got.OffsetIntervals) != 0 {
				t.Fatalf("standard tail with %s produced %+v, want omitted settings", tc.name, got)
			}
		})
	}
}

func TestResolveTZifFixedWithoutTransitionsIsPreserved(t *testing.T) {
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	for _, footer := range []string{"", "not-a-tz"} {
		t.Run("footer="+footer, func(t *testing.T) {
			data := string(syntheticTZif(nil, nil, []int32{3600}, []bool{false}, "TST", footer))
			f := newTestFixtures(t)
			writeSource(t, f.varTZ, data)
			got := f.resolve(at)
			requireOffset(t, got, 60)
			if got.DST != nil || len(got.OffsetIntervals) != 0 {
				t.Fatalf("fixed zero-transition TZif produced %+v", got)
			}
		})
	}
}

func TestResolveTZifValidFixedFooterAfterFinalTransitionIsPreserved(t *testing.T) {
	data := string(syntheticTZif(
		[]int64{time.Date(2020, time.January, 1, 0, 0, 0, 0, time.UTC).Unix()},
		[]byte{0}, []int32{3600}, []bool{false}, "TST", "UTC0",
	))
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	f := newTestFixtures(t)
	writeSource(t, f.varTZ, data)
	requireOffset(t, f.resolve(at), 0)
}

func TestResolveTZifUnboundedFinalDSTIsOmitted(t *testing.T) {
	data := string(syntheticTZif(
		[]int64{time.Date(1996, time.March, 31, 1, 0, 0, 0, time.UTC).Unix()},
		[]byte{1}, []int32{3600, 7200}, []bool{false, true}, "TST", "",
	))
	for _, instant := range []time.Time{
		time.Date(2026, time.January, 18, 12, 0, 0, 0, time.UTC),
		time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC),
	} {
		f := newTestFixtures(t)
		writeSource(t, f.varTZ, data)
		got := f.resolve(instant)
		if got.Timezone != "" || got.UTCOffsetMinutes != nil || got.DST != nil || len(got.OffsetIntervals) != 0 {
			t.Fatalf("unbounded final DST at %v produced %+v, want omitted settings", instant, got)
		}
	}
}

func TestResolveTZifStaleUnboundedDSTIntervalIsOmitted(t *testing.T) {
	transitions := []int64{
		time.Date(2025, time.March, 30, 1, 0, 0, 0, time.UTC).Unix(),
		time.Date(2025, time.October, 26, 1, 0, 0, 0, time.UTC).Unix(),
		time.Date(2027, time.March, 28, 1, 0, 0, 0, time.UTC).Unix(),
	}
	data := string(syntheticTZif(transitions, []byte{1, 0, 1}, []int32{3600, 7200}, []bool{false, true}, "TST", ""))
	now := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	f := newTestFixtures(t)
	writeSource(t, f.varTZ, data)
	got := f.resolve(now)
	requireOffset(t, got, 60)
	if len(got.OffsetIntervals) != 1 || got.OffsetIntervals[0] != (OffsetInterval{
		From: transitions[0], Until: transitions[1], Minutes: 120,
	}) {
		t.Fatalf("intervals = %+v, want only the explicit valid 2025 DST period", got.OffsetIntervals)
	}
}

func TestLeapYearEndBoundary(t *testing.T) {
	boundary := time.Date(2029, time.January, 1, 0, 0, 0, 0, time.UTC)
	midnight := time.Date(2028, time.December, 31, 0, 0, 0, 0, time.UTC)
	if got := leapYearEndBoundary(midnight); !got.Equal(boundary) {
		t.Fatalf("leapYearEndBoundary(%v) = %v, want %v", midnight, got, boundary)
	}
	for _, instant := range []time.Time{
		time.Date(2028, time.December, 31, 12, 0, 0, 0, time.UTC),
		time.Date(2027, time.December, 31, 0, 0, 0, 0, time.UTC),
		time.Date(2028, time.December, 30, 0, 0, 0, 0, time.UTC),
	} {
		if got := leapYearEndBoundary(instant); !got.IsZero() {
			t.Fatalf("leapYearEndBoundary(%v) = %v, want zero", instant, got)
		}
	}
}

func TestResolveRefreshesWhenSourceChanges(t *testing.T) {
	at := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	stubLoadLocation(t, noZoneDatabase)
	f := newTestFixtures(t)
	writeSource(t, f.varTZ, "MSK-3\n")
	requireOffset(t, f.resolve(at), 180)
	writeSource(t, f.varTZ, "VLAT-10\n")
	requireOffset(t, f.resolve(at), 600)

	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Europe/Berlin'\n\toption timezone 'CET-1CEST,M3.5.0,M10.5.0/3'\n")
	requireNamedWithOffset(t, f.resolve(at), "Europe/Berlin", 60)
	writeSource(t, f.openWRT(), "package system\nconfig system\n\toption zonename 'Asia/Tokyo'\n\toption timezone 'JST-9'\n")
	requireNamedWithOffset(t, f.resolve(at), "Asia/Tokyo", 540)
}
