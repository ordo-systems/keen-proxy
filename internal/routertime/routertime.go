// Package routertime resolves the router's configured display timezone from
// local system files. It never relies on time.Local or the daemon environment,
// so a process started with TZ=UTC still reports the router's zone. Settings
// are resolved from current files on each call so configuration changes and
// daylight saving transitions are observed without restarting the daemon.
package routertime

import (
	"encoding/binary"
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
// Timezone is a named IANA zone; UTCOffsetMinutes is signed minutes east of
// UTC when derivable; DST carries normalized recurring POSIX DST rules when
// the configured POSIX string defines daylight saving.
type Settings struct {
	Timezone         string
	UTCOffsetMinutes *int
	DST              *DST
}

// DST is the normalized recurring daylight-saving contract for the status API.
type DST struct {
	StandardMinutes int     `json:"standard_minutes"`
	DaylightMinutes int     `json:"daylight_minutes"`
	Start           DSTRule `json:"start"`
	End             DSTRule `json:"end"`
}

// DSTRule describes one POSIX transition rule. Every field is always present
// in JSON; day is used for J/N rules, month/week/weekday for M rules, and
// seconds is the signed local pre-transition wall-clock offset from midnight.
type DSTRule struct {
	Kind    string `json:"kind"`
	Day     int    `json:"day"`
	Month   int    `json:"month"`
	Week    int    `json:"week"`
	Weekday int    `json:"weekday"`
	Seconds int    `json:"seconds"`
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
	// Prefer its named forms before a binary TZif or POSIX fallback.
	if zone := zoneFromLink(src.Localtime); zone != "" {
		source, haveSource := readTZSource(src.Localtime)
		return namedSettings(zone, source, haveSource, now)
	}
	if zone := readTimezoneFile(src.TimezoneFile); zone != "" {
		return namedSettings(zone, tzFile{}, false, now)
	}
	if source, ok := readTZSource(src.Localtime); ok {
		if settings, ok := tzSettings(source, now); ok {
			return settings
		}
	}
	return Settings{}
}

// resolveOpenWRT combines the OpenWrt named zone with a numeric fallback and
// normalized DST rules from its configured POSIX timezone when valid.
func resolveOpenWRT(uci openWRTSettings, now time.Time) (Settings, bool) {
	zone := validZoneName(normalizeZoneName(uci.zoneName))
	if zone != "" {
		return namedSettings(zone, tzFile{posix: uci.timezone}, true, now), true
	}
	return posixSettings(uci.timezone, now)
}

// resolveTZSource resolves one explicit TZ setting source: a zoneinfo symlink
// supplies a named zone, otherwise the file's TZif data or POSIX string
// supplies the current settings. An invalid source falls through.
func resolveTZSource(path string, now time.Time) (Settings, bool) {
	if zone := zoneFromLink(path); zone != "" {
		source, haveSource := readTZSource(path)
		return namedSettings(zone, source, haveSource, now), true
	}
	if source, ok := readTZSource(path); ok {
		return tzSettings(source, now)
	}
	return Settings{}, false
}

// loadLocation is time.LoadLocation; tests may replace it to model routers
// without a local zone database.
var loadLocation = time.LoadLocation

// namedSettings returns a named zone with a numeric fallback when one can be
// derived locally for that same zone: first from the source's actual TZif
// data or the local Go zone database, otherwise from the source's configured
// POSIX string. Configured POSIX DST rules are attached only when no
// authoritative local zone won, so conflicting rules cannot override it.
func namedSettings(zone string, source tzFile, haveSource bool, now time.Time) Settings {
	settings := Settings{Timezone: zone}
	if haveSource && source.location != nil {
		if minutes, ok := locationOffset(source.location, now); ok {
			settings.UTCOffsetMinutes = &minutes
			return settings
		}
	}
	if location, err := loadLocation(zone); err == nil && location != nil {
		if minutes, ok := locationOffset(location, now); ok {
			settings.UTCOffsetMinutes = &minutes
			return settings
		}
	}
	if haveSource && source.posix != "" {
		if minutes, dst, ok := posixMinutes(source.posix, now); ok {
			settings.UTCOffsetMinutes = &minutes
			settings.DST = dst
		}
	}
	return settings
}

func locationOffset(location *time.Location, now time.Time) (int, bool) {
	if location == nil {
		return 0, false
	}
	_, seconds := now.In(location).Zone()
	return eastMinutes(seconds)
}

func posixSettings(spec string, now time.Time) (Settings, bool) {
	minutes, dst, ok := posixMinutes(spec, now)
	if !ok {
		return Settings{}, false
	}
	return Settings{UTCOffsetMinutes: &minutes, DST: dst}, true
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

// validZoneName accepts bounded canonical Area/Zone syntax or a safe IANA
// single-segment alias when the local zone database resolves it. Bare arbitrary
// names, process pseudo zones, and Local are rejected. The browser validates
// canonical names against its own database; numeric/DST fallback accompanies
// OpenWrt names when its timezone option is valid.
func validZoneName(name string) string {
	if len(name) == 0 || len(name) > maxZoneNameBytes || strings.EqualFold(name, "Local") {
		return ""
	}
	parts := strings.Split(name, "/")
	if len(parts) == 1 {
		if !validZonePart(name) {
			return ""
		}
		if name == "UTC" || name == "GMT" {
			return name
		}
		if location, err := loadLocation(name); err == nil && location != nil {
			return name
		}
		return ""
	}
	if len(parts) > 3 || !ianaAreaNames[parts[0]] {
		return ""
	}
	for _, part := range parts {
		if !validZonePart(part) {
			return ""
		}
	}
	return name
}

func validZonePart(part string) bool {
	if part == "" || part == "." || part == ".." {
		return false
	}
	for i := 0; i < len(part); i++ {
		switch c := part[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-', c == '+':
		default:
			return false
		}
	}
	return true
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

// tzFile is a readable timezone source: actual TZif binary data loaded into a
// bounded Location, or a POSIX TZ string from a text file.
type tzFile struct {
	location *time.Location
	posix    string
}

// readTZSource reads a bounded source file. TZif data is parsed from the
// actual binary by time.LoadLocationFromTZData rather than its footer text.
func readTZSource(path string) (tzFile, bool) {
	data, ok := readSmall(path, maxTZBytes)
	if !ok {
		return tzFile{}, false
	}
	if len(data) >= 4 && string(data[:4]) == "TZif" {
		if !validTZifHeader(data) {
			return tzFile{}, false
		}
		location, err := time.LoadLocationFromTZData("router", data)
		if err != nil {
			return tzFile{}, false
		}
		return tzFile{location: location}, true
	}
	return tzFile{posix: lastTZLine(data)}, true
}

// validTZifHeader bounds header counts by the file size before handing data
// to the standard parser, avoiding oversized allocations for corrupt files.
// Unsupported versions are rejected so a magic TZif header never falls through
// to text parsing.
func validTZifHeader(data []byte) bool {
	if len(data) < 44 || string(data[:4]) != "TZif" {
		return false
	}
	version := data[4]
	if version != 0 && version != '2' && version != '3' {
		return false
	}
	limit := uint32(len(data))
	var counts [6]uint32
	for i := range counts {
		value := binary.BigEndian.Uint32(data[20+i*4 : 24+i*4])
		if value > limit {
			return false
		}
		counts[i] = value
	}
	if version == 0 {
		return true
	}
	second := int64(44) + int64(counts[3])*4 + int64(counts[3]) + int64(counts[4])*6 +
		int64(counts[5]) + int64(counts[2])*8 + int64(counts[1]) + int64(counts[0])
	if second+44 > int64(len(data)) {
		return false
	}
	for i := 0; i < 6; i++ {
		if binary.BigEndian.Uint32(data[int(second)+20+i*4:int(second)+24+i*4]) > limit {
			return false
		}
	}
	return true
}

func tzSettings(source tzFile, now time.Time) (Settings, bool) {
	if source.location != nil {
		minutes, ok := locationOffset(source.location, now)
		if !ok {
			return Settings{}, false
		}
		return Settings{UTCOffsetMinutes: &minutes}, true
	}
	return posixSettings(source.posix, now)
}

// lastTZLine returns the last non-empty printable line from a text TZ file.
func lastTZLine(data []byte) string {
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
