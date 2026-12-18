// Package routertime resolves the router's configured display timezone from
// local system files. It never relies on time.Local or the daemon environment,
// so a process started with TZ=UTC still reports the router's zone. Settings
// are resolved from current files on each call so configuration changes and
// daylight saving transitions are observed without restarting the daemon.
package routertime

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	maxConfigBytes   = 16 << 10
	maxTZBytes       = 64 << 10
	maxZoneFileBytes = 256
	maxTZSpecLength  = 128
	maxZoneNameBytes = 64
	maxLinkDepth     = 4
)

// Settings is the router timezone advertised through the API status.
// Timezone is a named IANA zone; UTCOffsetMinutes is used only as a fallback
// when no named zone is available and is signed minutes east of UTC.
type Settings struct {
	Timezone         string
	UTCOffsetMinutes *int
}

// Sources lists local files inspected for router timezone configuration.
// Empty paths and entries are skipped.
type Sources struct {
	OpenWRTConfig string
	TZFiles       []string
	Localtime     string
	TimezoneFile  string
}

// DefaultSources returns the live configuration locations used by OpenWrt,
// Keenetic, and Entware in authority order. OpenWrt stores named and POSIX
// settings in UCI /etc/config/system. Keenetic writes its router setting to
// /var/TZ (commonly linked from /etc/TZ). Entware may provide /opt/etc/TZ.
// Generic /etc/localtime and /etc/timezone metadata are consulted last so a
// stale host link cannot override an explicit router setting.
func DefaultSources() Sources {
	return Sources{
		OpenWRTConfig: "/etc/config/system",
		TZFiles:       []string{"/var/TZ", "/etc/TZ", "/opt/etc/TZ"},
		Localtime:     "/etc/localtime",
		TimezoneFile:  "/etc/timezone",
	}
}

// Resolve reads the router's current timezone settings in authority order.
// A named IANA zone is preferred within a source and is accompanied by a
// numeric fallback when locally derivable from time.LoadLocation or from the
// same source's configured POSIX timezone option. Unknown or unreadable
// settings produce a zero Settings.
func Resolve(src Sources, now time.Time) Settings {
	uci := parseOpenWRT(src.OpenWRTConfig)
	if settings, ok := resolveOpenWRT(uci, now); ok {
		return settings
	}
	for _, path := range src.TZFiles {
		if settings, ok := resolveTZSource(path, now); ok {
			return settings
		}
	}
	// Generic host metadata is lower authority than explicit router settings.
	// Prefer its named forms before a binary TZif footer fallback.
	if zone := zoneFromLink(src.Localtime); zone != "" {
		return namedSettings(zone, zoneFileString(src.Localtime), now)
	}
	if zone := readTimezoneFile(src.TimezoneFile); zone != "" {
		return namedSettings(zone, "", now)
	}
	if minutes, ok := posixMinutes(zoneFileString(src.Localtime), now); ok {
		return Settings{UTCOffsetMinutes: &minutes}
	}
	return Settings{}
}

// resolveOpenWRT combines the OpenWrt named zone with a numeric fallback when
// both are valid, so browsers without the named zone still get the configured
// offset.
func resolveOpenWRT(uci openWRTSettings, now time.Time) (Settings, bool) {
	zone := validZoneName(normalizeZoneName(uci.zoneName))
	if zone != "" {
		return namedSettings(zone, uci.timezone, now), true
	}
	if minutes, ok := posixMinutes(uci.timezone, now); ok {
		return Settings{UTCOffsetMinutes: &minutes}, true
	}
	return Settings{}, false
}

// resolveTZSource resolves one explicit TZ setting source: a zoneinfo symlink
// supplies a named zone, otherwise the file's POSIX string supplies the
// current offset. An invalid source falls through to the next authority.
func resolveTZSource(path string, now time.Time) (Settings, bool) {
	if zone := zoneFromLink(path); zone != "" {
		return namedSettings(zone, zoneFileString(path), now), true
	}
	if minutes, ok := posixMinutes(zoneFileString(path), now); ok {
		return Settings{UTCOffsetMinutes: &minutes}, true
	}
	return Settings{}, false
}

// loadLocation is time.LoadLocation; tests may replace it to model routers
// without a local zone database.
var loadLocation = time.LoadLocation

// namedSettings returns a named zone with a numeric fallback when one can be
// derived locally for that same zone: first from the local Go zone database,
// otherwise from the source's configured POSIX string. Unrelated sources are
// never consulted for this fallback.
func namedSettings(zone, configuredPOSIX string, now time.Time) Settings {
	settings := Settings{Timezone: zone}
	if location, err := loadLocation(zone); err == nil && location != nil {
		_, seconds := now.In(location).Zone()
		if minutes, ok := eastMinutes(seconds); ok {
			settings.UTCOffsetMinutes = &minutes
			return settings
		}
	}
	if minutes, ok := posixMinutes(configuredPOSIX, now); ok {
		settings.UTCOffsetMinutes = &minutes
	}
	return settings
}

type openWRTSettings struct {
	zoneName string
	timezone string
}

// parseOpenWRT extracts timezone options from sections of type system in the
// UCI system configuration. Other sections, such as timeserver, are ignored
// so their options cannot be mistaken for router settings.
func parseOpenWRT(path string) openWRTSettings {
	data, ok := readSmall(path, maxConfigBytes)
	if !ok {
		return openWRTSettings{}
	}
	var out openWRTSettings
	inSystem := false
	for _, line := range strings.Split(string(data), "\n") {
		fields := uciFields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "config":
			inSystem = fields[1] == "system"
		case "option":
			if !inSystem || len(fields) < 3 {
				continue
			}
			switch fields[1] {
			case "zonename":
				out.zoneName = fields[2]
			case "timezone":
				out.timezone = fields[2]
			}
		}
	}
	return out
}

// uciFields splits one UCI line into fields, honoring single and double
// quotes and comments that start outside a quoted value.
func uciFields(line string) []string {
	var fields []string
	for i := 0; i < len(line); {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t' || line[i] == '\r') {
			i++
		}
		if i >= len(line) || line[i] == '#' {
			break
		}
		var field strings.Builder
		if quote := line[i]; quote == '\'' || quote == '"' {
			i++
			for i < len(line) && line[i] != quote {
				if quote == '"' && line[i] == '\\' && i+1 < len(line) {
					i++
				}
				field.WriteByte(line[i])
				i++
			}
			if i < len(line) {
				i++
			}
		} else {
			for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '\r' && line[i] != '#' {
				field.WriteByte(line[i])
				i++
			}
		}
		fields = append(fields, field.String())
	}
	return fields
}

func normalizeZoneName(name string) string {
	return strings.ReplaceAll(strings.TrimSpace(name), " ", "_")
}

// ianaAreaNames are the top-level directories of the IANA timezone database,
// including backward-compatible aliases.
var ianaAreaNames = map[string]bool{
	"Africa": true, "America": true, "Antarctica": true, "Arctic": true,
	"Asia": true, "Atlantic": true, "Australia": true, "Brazil": true,
	"Canada": true, "Chile": true, "Etc": true, "Europe": true, "Indian": true,
	"Mexico": true, "Pacific": true, "SystemV": true, "US": true,
}

// validZoneName accepts only bounded canonical Area/Zone syntax or the UTC/GMT
// abbreviations. Bare arbitrary names and process pseudo zones are rejected.
// The browser validates the named zone against its own database; a numeric
// fallback accompanies OpenWrt names when its timezone option is valid.
func validZoneName(name string) string {
	if len(name) == 0 || len(name) > maxZoneNameBytes {
		return ""
	}
	parts := strings.Split(name, "/")
	if len(parts) == 1 {
		if name == "UTC" || name == "GMT" {
			return name
		}
		return ""
	}
	if len(parts) > 3 || !ianaAreaNames[parts[0]] {
		return ""
	}
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return ""
		}
		for i := 0; i < len(part); i++ {
			switch c := part[i]; {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-', c == '+':
			default:
				return ""
			}
		}
	}
	return name
}

// zoneFromLink follows a short symlink chain and extracts an IANA zone when a
// target lies under a zoneinfo directory. It never follows links outside the
// bounded chain and does not require the target file to exist.
func zoneFromLink(path string) string {
	for range maxLinkDepth {
		if path == "" {
			return ""
		}
		target, err := os.Readlink(path)
		if err != nil {
			return ""
		}
		if zone := zoneFromZoneinfoPath(target); zone != "" {
			return zone
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(path), target)
		}
		path = filepath.Clean(target)
	}
	return ""
}

func zoneFromZoneinfoPath(target string) string {
	target = filepath.ToSlash(target)
	const marker = "/zoneinfo/"
	var rest string
	switch {
	case strings.HasPrefix(target, "zoneinfo/"):
		rest = strings.TrimPrefix(target, "zoneinfo/")
	case strings.Contains(target, marker):
		rest = target[strings.LastIndex(target, marker)+len(marker):]
	default:
		return ""
	}
	rest = strings.TrimPrefix(rest, "posix/")
	rest = strings.TrimPrefix(rest, "right/")
	return validZoneName(rest)
}

func readTimezoneFile(path string) string {
	data, ok := readSmall(path, maxZoneFileBytes)
	if !ok {
		return ""
	}
	line := string(data)
	if i := strings.IndexByte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	return validZoneName(normalizeZoneName(line))
}

// zoneFileString returns the last non-empty line from a TZ configuration or
// TZif file. TZif v2/v3 files end with a POSIX TZ string, and Keenetic stores
// its POSIX setting as a single line.
func zoneFileString(path string) string {
	data, ok := readSmall(path, maxTZBytes)
	if !ok {
		return ""
	}
	lines := strings.Split(string(data), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if line == "" {
			continue
		}
		if len(line) > maxTZSpecLength || !printableASCII(line) {
			return ""
		}
		return line
	}
	return ""
}

// readSmall opens path and returns its content only when it is a regular file
// no larger than limit. The post-open stat prevents blocking on devices, and
// the LimitReader protects against files growing between stat and read.
func readSmall(path string, limit int64) ([]byte, bool) {
	if path == "" {
		return nil, false
	}
	// Stat before opening so a FIFO or device path cannot block the open.
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, false
	}
	return data, true
}

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}
