package model

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
)

// MaxGeoIPDatabases bounds configured databases, including built-ins.
const MaxGeoIPDatabases = 12

// LegacyGeoIPID names the custom database migrated from geoip.url or geoip.file.
const LegacyGeoIPID = "custom"

var (
	resourceID  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	geoCategory = regexp.MustCompile(`^[A-Z0-9][A-Z0-9-]{0,39}$`)
)

// GeoIPKindCategory marks a custom database whose iso_code values are labels
// such as RU-BLOCKED; it serves Group.Categories, never country lookups.
const GeoIPKindCategory = geoip.KindCategory

// GeoIPDownloadRoute identifies the configured GeoIP download exit.
// Both fields are nil when downloads use the direct route.
type GeoIPDownloadRoute struct {
	Connection   *Connection
	Subscription *Subscription
}

// GeoIPDownloadRoute resolves the configured route without following fallbacks.
// Both fields are nil for direct downloads. Disabled connections and disabled,
// empty, or selection-required subscriptions retain their references; runtime
// updates report their unavailability rather than switching routes.
func (c *Config) GeoIPDownloadRoute() (GeoIPDownloadRoute, error) {
	id := c.GeoIP.DownloadVia
	switch id {
	case "", TargetDirect:
		return GeoIPDownloadRoute{}, nil
	case TargetBlock:
		return GeoIPDownloadRoute{}, fmt.Errorf("geoip.download_via: %q is not a download route", id)
	}
	if sub := c.SubscriptionByID(id); sub != nil {
		return GeoIPDownloadRoute{Subscription: sub}, nil
	}
	i := slices.IndexFunc(c.Connections, func(cn Connection) bool { return cn.ID == id })
	if i < 0 {
		return GeoIPDownloadRoute{}, fmt.Errorf("geoip.download_via: unknown connection %q", id)
	}
	cn := &c.Connections[i]
	if cn.Subscription != "" {
		return GeoIPDownloadRoute{}, fmt.Errorf("geoip.download_via: %q is a subscription member, not a standalone connection", id)
	}
	if cn.SupportsGeoIPDownload() {
		return GeoIPDownloadRoute{Connection: cn}, nil
	}
	return GeoIPDownloadRoute{}, fmt.Errorf("geoip.download_via: %q is not a TCP-capable tunnel or bound router interface", id)
}

// SupportsGeoIPDownload reports whether the connection's structural type can
// carry GeoIP HTTP downloads. Subscription members cannot use bound direct exits.
func (cn *Connection) SupportsGeoIPDownload() bool {
	if cn == nil {
		return false
	}
	switch cn.Type {
	case ConnWireGuard, ConnAmneziaWG, ConnLink:
		return true
	case ConnSingBox:
		return geoIPRawProfile(cn)
	default:
		return false
	}
}

func geoIPRawProfile(cn *Connection) bool {
	if cn.Endpoint != nil {
		return cn.Outbound == nil && cn.Endpoint["type"] == "wireguard"
	}
	out := cn.Outbound
	switch out["type"] {
	case "direct":
		if cn.Subscription != "" {
			return false
		}
		// Match the router interface editor's canonical shape. Extra fields could
		// bypass the binding (detour) or override the requested destination.
		bind, _ := out["bind_interface"].(string)
		return len(out) == 2 && strings.TrimSpace(bind) != ""
	case "socks", "http", "shadowsocks", "snell", "vmess", "vless", "trojan", "tuic",
		"hysteria", "hysteria2", "ssh", "anytls", "trusttunnel":
		return geoIPRawTCP(out["network"])
	case "masque":
		return geoIPRawTCP(out["network_list"])
	default:
		// Raw selectors and downstream helpers are not standalone exits.
		return false
	}
}

func geoIPRawTCP(network any) bool {
	switch n := network.(type) {
	case []any:
		return len(n) == 0 || slices.Contains(n, any("tcp"))
	case []string:
		return len(n) == 0 || slices.Contains(n, "tcp")
	case string:
		return n == "" || n == "tcp"
	default:
		return network == nil
	}
}

// IsBuiltin reports whether the entry references a bundled source.
func (d GeoIPDatabase) IsBuiltin() bool {
	_, ok := geoip.FindBuiltin(d.ID)
	return ok
}

// IsCategory reports whether the database serves categories instead of countries.
func (d GeoIPDatabase) IsCategory() bool {
	if b, ok := geoip.FindBuiltin(d.ID); ok {
		return b.Kind == geoip.KindCategory
	}
	return d.Kind == GeoIPKindCategory
}

func (g GeoIP) hasCategories() bool {
	for _, d := range g.Databases {
		if d.Enabled && d.IsCategory() {
			return true
		}
	}
	return false
}

// DisplayName returns the catalog name of a built-in, or the custom name or ID.
func (d GeoIPDatabase) DisplayName() string {
	if b, ok := geoip.FindBuiltin(d.ID); ok {
		return b.Name
	}
	if d.Name != "" {
		return d.Name
	}
	return d.ID
}

// defaults migrates single-database settings and appends missing built-ins.
// A new configuration uses the built-in default states; built-ins introduced
// after a configuration was written start disabled so routing does not change.
func (g *GeoIP) defaults() {
	if len(g.Databases) == 0 {
		g.migrateLegacyDatabase()
	}
	fresh := len(g.Databases) == 0
	for _, b := range geoip.Builtins {
		if !slices.ContainsFunc(g.Databases, func(d GeoIPDatabase) bool { return d.ID == b.ID }) {
			g.Databases = append(g.Databases, GeoIPDatabase{ID: b.ID, Enabled: fresh && b.Enabled})
		}
	}
}

// migrateLegacyDatabase consumes the legacy fields only for an unconfigured list.
func (g *GeoIP) migrateLegacyDatabase() {
	file, url := g.File, g.URL
	g.URL, g.File = "", ""
	switch {
	case file != "":
		// A local file used to disable downloads entirely.
		url = ""
	case url == "":
		return
	default:
		dbip, _ := geoip.FindBuiltin("dbip")
		if url == dbip.Source.(geoip.URLSource).URL {
			return
		}
	}
	g.Databases = []GeoIPDatabase{{ID: LegacyGeoIPID, Name: "Custom", URL: url, File: file, Enabled: true}}
}

func (g GeoIP) validate(add func(string, ...any)) {
	if g.URL != "" || g.File != "" {
		add("geoip: url and file are replaced by geoip.databases")
	}
	if len(g.Databases) > MaxGeoIPDatabases {
		add("geoip.databases: at most %d databases", MaxGeoIPDatabases)
	}
	seen := map[string]bool{}
	for i, d := range g.Databases {
		where := fmt.Sprintf("geoip.databases[%d] %q", i, d.ID)
		switch {
		case !resourceID.MatchString(d.ID):
			add("%s: id requires lowercase Latin letters, digits and hyphens, up to 40 characters", where)
		case seen[d.ID]:
			add("%s: duplicate id", where)
		}
		seen[d.ID] = true
		if utf8.RuneCountInString(d.Name) > 64 {
			add("%s: name is longer than 64 characters", where)
		}
		d.validateSource(where, add)
	}
}

// validateSource leaves built-in source metadata to the catalog.
func (d GeoIPDatabase) validateSource(where string, add func(string, ...any)) {
	if d.IsBuiltin() {
		if d != (GeoIPDatabase{ID: d.ID, Enabled: d.Enabled}) {
			add("%s: built-in databases cannot change name, kind, url or file", where)
		}
		return
	}
	if d.Kind != "" && d.Kind != GeoIPKindCategory {
		add("%s: kind can only be %q", where, GeoIPKindCategory)
	}
	switch {
	case (d.URL == "") == (d.File == ""):
		add("%s: set either url or file", where)
	case d.URL != "":
		if !validHTTPSDownloadURL(d.URL) {
			add("%s: requires an HTTPS URL without user name or password", where)
		}
	case !filepath.IsAbs(d.File):
		add("%s: file must be an absolute path", where)
	}
}
