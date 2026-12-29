package model

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func geoIDs(g GeoIP) string {
	var s []string
	for _, d := range g.Databases {
		mark := "-"
		if d.Enabled {
			mark = "+"
		}
		s = append(s, mark+d.ID)
	}
	return strings.Join(s, " ")
}

func TestGeoIPDefaultsAndMigration(t *testing.T) {
	var all []string
	for _, b := range geoip.Builtins {
		all = append(all, b.ID)
	}
	for name, tc := range map[string]struct {
		in   GeoIP
		want string
	}{
		"fresh":        {GeoIP{}, "+dbip -ip-location-db -loyalsoldier -ip2location-lite -runetfreedom-ru -runetfreedom-services"},
		"legacy file":  {GeoIP{File: "/opt/geo.mmdb", URL: "https://x.example/{month}"}, "+custom -dbip -ip-location-db -loyalsoldier -ip2location-lite -runetfreedom-ru -runetfreedom-services"},
		"legacy url":   {GeoIP{URL: "https://mirror.example/db-{month}.mmdb.gz"}, "+custom -dbip -ip-location-db -loyalsoldier -ip2location-lite -runetfreedom-ru -runetfreedom-services"},
		"legacy dbip":  {GeoIP{URL: "https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz"}, "+dbip -ip-location-db -loyalsoldier -ip2location-lite -runetfreedom-ru -runetfreedom-services"},
		"new builtins": {GeoIP{Databases: []GeoIPDatabase{{ID: "loyalsoldier", Enabled: true}}}, "+loyalsoldier -dbip -ip-location-db -ip2location-lite -runetfreedom-ru -runetfreedom-services"},
	} {
		g := tc.in
		g.defaults()
		assert.Equal(t, tc.want, geoIDs(g), "%s (built-ins %v)", name, all)
		assert.Empty(t, g.URL, "%s: legacy URL not cleared", name)
		assert.Empty(t, g.File, "%s: legacy file not cleared", name)
		var errs []string
		g.validate(func(f string, a ...any) { errs = append(errs, f) })
		assert.Empty(t, errs, "%s", name)
	}
	g := GeoIP{File: "/opt/geo.mmdb", URL: "https://x.example/db"}
	g.defaults()
	d := g.Databases[0]
	assert.Equal(t, "/opt/geo.mmdb", d.File, "a local file used to disable downloads")
	assert.Empty(t, d.URL, "a local file used to disable downloads")
}

func TestGeoIPValidation(t *testing.T) {
	for name, db := range map[string]GeoIPDatabase{
		"plain http":       {ID: "c1", URL: "http://geo.example/db.mmdb"},
		"credentials":      {ID: "c1", URL: "https://user:pass@geo.example/db.mmdb"},
		"url and file":     {ID: "c1", URL: "https://geo.example/db.mmdb", File: "/opt/db.mmdb"},
		"neither":          {ID: "c1", Name: "Empty"},
		"relative file":    {ID: "c1", File: "geo.mmdb"},
		"bad id":           {ID: "../etc", URL: "https://geo.example/db.mmdb"},
		"builtin with url": {ID: "dbip", URL: "https://geo.example/db.mmdb"},
		"long name":        {ID: "c1", Name: strings.Repeat("a", 65), File: "/opt/db.mmdb"},
	} {
		g := GeoIP{Databases: []GeoIPDatabase{db}}
		g.defaults()
		var errs []string
		g.validate(func(f string, a ...any) { errs = append(errs, f) })
		assert.NotEmpty(t, errs, "%s: want error", name)
	}
	// The limit counts characters: 64 Cyrillic letters occupy 128 bytes.
	g := GeoIP{Databases: []GeoIPDatabase{{ID: "c1", Name: strings.Repeat("\u0436", 64), URL: "https://geo.example/db-{month}.mmdb.gz"}, {ID: "c1", File: "/opt/a.mmdb"}}}
	var errs []string
	g.validate(func(f string, a ...any) { errs = append(errs, f) })
	if assert.Len(t, errs, 1, "duplicate id") {
		assert.Contains(t, errs[0], "duplicate", "duplicate id")
	}
	g = GeoIP{URL: "https://x.example/db", Databases: []GeoIPDatabase{{ID: "dbip"}}}
	errs = nil
	g.validate(func(f string, a ...any) { errs = append(errs, f) })
	assert.Len(t, errs, 1, "legacy fields next to the list")
}

func TestGeoIPRoundTripsThroughYAML(t *testing.T) {
	c, err := Parse([]byte(validYAML + "geoip:\n  databases:\n    - {id: loyalsoldier, enabled: true}\n    - {id: own, name: Own, url: \"https://geo.example/c.mmdb\", enabled: true}\n"))
	require.NoError(t, err)
	require.Equal(t, "+loyalsoldier +own -dbip -ip-location-db -ip2location-lite -runetfreedom-ru -runetfreedom-services", geoIDs(c.GeoIP))
	require.Equal(t, geoIDs(c.GeoIP), geoIDs(c.Clone().GeoIP))
}

func TestGeoIPKinds(t *testing.T) {
	require.True(t, (GeoIPDatabase{ID: "runetfreedom-ru"}).IsCategory(), "built-in kinds come from the catalog")
	require.False(t, (GeoIPDatabase{ID: "dbip"}).IsCategory(), "built-in kinds come from the catalog")
	require.True(t, (GeoIPDatabase{ID: "c1", Kind: "category"}).IsCategory(), "custom category database")
	for name, db := range map[string]GeoIPDatabase{
		"builtin kind": {ID: "runetfreedom-ru", Kind: "category"},
		"unknown kind": {ID: "c1", URL: "https://geo.example/c.mmdb", Kind: "asn"},
	} {
		g := GeoIP{Databases: []GeoIPDatabase{db}}
		var errs []string
		g.validate(func(f string, a ...any) { errs = append(errs, f) })
		assert.NotEmpty(t, errs, "%s: want error", name)
	}
	c, err := Parse([]byte(validYAML + "geoip: {databases: [{id: runetfreedom-services, enabled: true}]}\n"))
	require.NoError(t, err)
	c.Groups = append(c.Groups, Group{Name: "Services", Target: "fi", Categories: []string{" telegram "}})
	c.Defaults()
	require.NoError(t, c.Validate())
	require.Equal(t, "TELEGRAM", c.Groups[len(c.Groups)-1].Categories[0])
	c.Groups[len(c.Groups)-1].Categories = []string{"RU BLOCKED"}
	require.Error(t, c.Validate(), "want label error")
}

func TestGeoIPDownloadRouteRoundTrip(t *testing.T) {
	for _, route := range []string{"", TargetDirect, "fi"} {
		t.Run(route, func(t *testing.T) {
			raw := validYAML
			if route != "" {
				raw += "geoip: {download_via: " + route + "}\n"
			}
			cfg, err := Parse([]byte(raw))
			require.NoError(t, err)
			for _, encode := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
				b, err := encode(cfg)
				require.NoError(t, err)
				if route == "" {
					require.NotContains(t, string(b), "download_via", "unexpected serialized geoip.download_via for %q", route)
				} else {
					require.Contains(t, string(b), "download_via", "unexpected serialized geoip.download_via for %q", route)
				}
			}
			require.Equal(t, route, cfg.Clone().GeoIP.DownloadVia)
		})
	}
}

func TestGeoIPDownloadRouteValidation(t *testing.T) {
	rawTCP := func(typ string) map[string]any {
		return map[string]any{"type": typ}
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		err  string
	}{
		{"native", func(c *Config) {}, ""},
		{"disabled", func(c *Config) { c.Connections[0].Disabled, c.Connections[0].Fallback = true, TargetDirect }, ""},
		{"unknown", func(c *Config) { c.GeoIP.DownloadVia = "missing" }, "unknown connection"},
		{"block", func(c *Config) { c.GeoIP.DownloadVia = TargetBlock }, "not a download route"},
		{"feed", func(c *Config) {
			c.Subscriptions = []Subscription{{ID: "feed", URL: "https://feed.example/list", Mode: SubscriptionAuto}}
			c.GeoIP.DownloadVia = "feed"
		}, ""},
		{"disabled feed", func(c *Config) {
			c.Subscriptions = []Subscription{{ID: "feed", URL: "https://feed.example/list", Mode: SubscriptionAuto, Disabled: true}}
			c.GeoIP.DownloadVia = "feed"
		}, ""},
		{"selection required feed", func(c *Config) {
			c.Subscriptions = []Subscription{{ID: "feed", URL: "https://feed.example/list", Mode: SubscriptionManual, SelectionRequired: true}}
			c.GeoIP.DownloadVia = "feed"
		}, ""},
		{"member", func(c *Config) { c.Connections[0].Subscription = "feed" }, "is a subscription member"},
		{"bound interface", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "nwg0"}}
		}, ""},
		{"extra direct options", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "nwg0", "detour": TargetDirect}}
		}, "not a TCP-capable tunnel"},
		{"blank binding", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": " "}}
		}, "not a TCP-capable tunnel"},
		{"raw proxy", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: rawTCP("http")}
		}, ""},
		{"raw WireGuard", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Endpoint: rawTCP("wireguard")}
		}, ""},
		{"raw obsolete WireGuard outbound", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: rawTCP("wireguard")}
		}, "not a TCP-capable tunnel"},
		{"raw unsupported endpoint", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Endpoint: rawTCP("tailscale")}
		}, "not a TCP-capable tunnel"},
		{"raw direct", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: rawTCP("direct")}
		}, "not a TCP-capable tunnel"},
		{"raw unknown", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: rawTCP("unknown")}
		}, "not a TCP-capable tunnel"},
		{"raw selector", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: rawTCP("selector")}
		}, "not a TCP-capable tunnel"},
		{"UDP-only", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: map[string]any{"type": "socks", "network": "udp"}}
		}, "not a TCP-capable tunnel"},
		{"UDP-only list", func(c *Config) {
			c.Connections[0] = Connection{ID: "fi", Type: ConnSingBox, Outbound: map[string]any{"type": "masque", "network_list": []any{"udp"}}}
		}, "not a TCP-capable tunnel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(validYAML))
			require.NoError(t, err)
			cfg.DNS.Upstreams = nil // missing pinned DNS is diagnosed at update time
			cfg.GeoIP.DownloadVia = "fi"
			tc.edit(cfg)
			err = cfg.Validate()
			if tc.err == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, "geoip.download_via:")
				require.ErrorContains(t, err, tc.err)
			}
		})
	}
}

func TestGeoIPDefaultsPreserveSourcePriority(t *testing.T) {
	const catalogURL = "https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz"
	const customURL = "https://geo.example/db-{month}.mmdb.gz"
	const customFile = "/synthetic/local.mmdb"
	disabledTail := []GeoIPDatabase{
		{ID: "ip-location-db"},
		{ID: "loyalsoldier"},
		{ID: "ip2location-lite"},
		{ID: "runetfreedom-ru"},
		{ID: "runetfreedom-services"},
	}
	fresh := slices.Concat([]GeoIPDatabase{{ID: "dbip", Enabled: true}}, disabledTail)
	migrated := slices.Concat([]GeoIPDatabase{{ID: "dbip"}}, disabledTail)
	for _, tt := range []struct {
		name string
		in   GeoIP
		want GeoIP
	}{
		{
			name: "fresh",
			want: GeoIP{Databases: fresh},
		},
		{
			name: "legacy_catalog_url",
			in:   GeoIP{URL: catalogURL},
			want: GeoIP{Databases: fresh},
		},
		{
			name: "legacy_custom_url",
			in:   GeoIP{URL: customURL},
			want: GeoIP{Databases: slices.Concat([]GeoIPDatabase{
				{ID: "custom", Name: "Custom", URL: customURL, Enabled: true},
			}, migrated)},
		},
		{
			name: "legacy_file_over_catalog_url",
			in:   GeoIP{File: customFile, URL: catalogURL},
			want: GeoIP{Databases: slices.Concat([]GeoIPDatabase{
				{ID: "custom", Name: "Custom", File: customFile, Enabled: true},
			}, migrated)},
		},
		{
			name: "configured_list_with_legacy_fields",
			in: GeoIP{URL: customURL, File: customFile, Databases: []GeoIPDatabase{
				{ID: "runetfreedom-services", Enabled: true},
				{ID: "own", Name: "Own", File: customFile, Enabled: true},
				{ID: "dbip"},
			}},
			want: GeoIP{URL: customURL, File: customFile, Databases: []GeoIPDatabase{
				{ID: "runetfreedom-services", Enabled: true},
				{ID: "own", Name: "Own", File: customFile, Enabled: true},
				{ID: "dbip"},
				{ID: "ip-location-db"},
				{ID: "loyalsoldier"},
				{ID: "ip2location-lite"},
				{ID: "runetfreedom-ru"},
			}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{GeoIP: tt.in}
			for call := 1; call <= 2; call++ {
				cfg.Defaults()
				got := cfg.GeoIP
				assert.Equal(t, tt.want.URL, got.URL, "call %d: legacy URL", call)
				assert.Equal(t, tt.want.File, got.File, "call %d: legacy file", call)
				assert.Equal(t, tt.want.Databases, got.Databases, "call %d: databases", call)
			}
		})
	}
}

func TestGeoIPDownloadRouteSelectionAndOwnership(t *testing.T) {
	const route = "download"
	link := Connection{ID: route, Type: ConnLink}
	backup := Connection{ID: "backup", Type: ConnWireGuard}
	for _, tt := range []struct {
		name        string
		id          string
		connections []Connection
		feeds       []Subscription
		connPos     int // One-based; zero means no configured connection.
		feedPos     int // One-based; zero means no configured subscription.
		wantErr     string
	}{
		{
			name:        "omitted_uses_direct",
			connections: []Connection{{ID: "", Type: ConnLink}},
			feeds:       []Subscription{{ID: ""}},
		},
		{
			name:        "direct_reserved_before_configured_ids",
			id:          TargetDirect,
			connections: []Connection{{ID: "direct", Type: ConnLink}},
			feeds:       []Subscription{{ID: "direct"}},
		},
		{
			name:        "block_reserved_before_configured_ids",
			id:          TargetBlock,
			connections: []Connection{{ID: "block", Type: ConnLink}},
			feeds:       []Subscription{{ID: "block"}},
			wantErr:     `geoip.download_via: "block" is not a download route`,
		},
		{
			name:        "subscription_wins_id_collision",
			id:          route,
			connections: []Connection{link, backup},
			feeds:       []Subscription{{ID: route, Mode: SubscriptionManual, Selected: "backup"}},
			feedPos:     1,
		},
		{
			name:    "disabled_subscription_returns_owned_element",
			id:      route,
			feeds:   []Subscription{{ID: "other", Mode: SubscriptionAuto}, {ID: route, Mode: SubscriptionAuto, Disabled: true}},
			feedPos: 2,
		},
		{
			name:    "empty_subscription_returns_owned_element",
			id:      route,
			feeds:   []Subscription{{ID: route, Mode: SubscriptionAuto}},
			feedPos: 1,
		},
		{
			name:    "selection_required_subscription_returns_owned_element",
			id:      route,
			feeds:   []Subscription{{ID: route, Mode: SubscriptionManual, SelectionRequired: true}},
			feedPos: 1,
		},
		{
			name: "member_rejected_before_profile_even_without_feed",
			id:   route,
			connections: []Connection{
				{ID: route, Type: "unsupported", Subscription: "unlisted"}, link,
			},
			wantErr: `geoip.download_via: "download" is a subscription member, not a standalone connection`,
		},
		{
			name:        "unknown_does_not_pick_another_connection",
			id:          route,
			connections: []Connection{backup},
			wantErr:     `geoip.download_via: unknown connection "download"`,
		},
		{
			name: "rejected_first_match_does_not_pick_later_match_or_fallback",
			id:   route,
			connections: []Connection{
				{ID: route, Type: ConnSingBox, Outbound: map[string]any{"type": "socks", "network": "udp"}, Fallback: "backup"},
				link, backup,
			},
			wantErr: `geoip.download_via: "download" is not a TCP-capable tunnel or bound router interface`,
		},
		{
			name: "disabled_link_returns_first_matching_owned_element",
			id:   route,
			connections: []Connection{
				backup, {ID: route, Type: ConnLink, Disabled: true, Fallback: "backup"}, link,
			},
			connPos: 2,
		},
		{
			name:        "wireguard",
			id:          route,
			connections: []Connection{backup, {ID: route, Type: ConnWireGuard}},
			connPos:     2,
		},
		{
			name:        "amneziawg",
			id:          route,
			connections: []Connection{{ID: route, Type: ConnAmneziaWG}},
			connPos:     1,
		},
		{
			name: "bound_router_interface",
			id:   route,
			connections: []Connection{
				{ID: route, Type: ConnSingBox, Outbound: map[string]any{"type": "direct", "bind_interface": "synthetic0"}},
			},
			connPos: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{GeoIP: GeoIP{DownloadVia: tt.id}, Connections: tt.connections, Subscriptions: tt.feeds}
			got, err := cfg.GeoIPDownloadRoute()
			if tt.wantErr == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tt.wantErr)
			}
			var wantConn *Connection
			if tt.connPos > 0 {
				wantConn = &cfg.Connections[tt.connPos-1]
			}
			var wantSub *Subscription
			if tt.feedPos > 0 {
				wantSub = &cfg.Subscriptions[tt.feedPos-1]
			}
			if wantConn == nil {
				assert.Nil(t, got.Connection)
			} else {
				assert.Same(t, wantConn, got.Connection, "want original config element")
			}
			if wantSub == nil {
				assert.Nil(t, got.Subscription)
			} else {
				assert.Same(t, wantSub, got.Subscription, "want original config element")
			}
		})
	}
}

func assertGeoIPDiagnostics(t *testing.T, g GeoIP, want ...string) {
	t.Helper()
	cfg := Config{Failover: Failover{URL: "https://health.example.test/check"}}
	cfg.Defaults()
	cfg.API.TokenFile = "/synthetic/panel-token"
	// Validate the supplied settings without Defaults migrating or appending to them.
	cfg.GeoIP = g
	err := cfg.Validate()
	if len(want) == 0 {
		assert.NoError(t, err, "valid GeoIP settings rejected")
		return
	}
	wantText := "invalid configuration:\n  " + strings.Join(want, "\n  ")
	assert.EqualError(t, err, wantText, "GeoIP diagnostics")
}

func TestGeoIPValidateRegressionOrder(t *testing.T) {
	longName := strings.Repeat("\u00e9", 65)
	databases := []GeoIPDatabase{
		{ID: "dbip"},
		{ID: "bad/ID", Name: longName, Kind: "country", URL: "http://geo.example.test/db.mmdb", File: "relative.mmdb"},
		{ID: "dbip", Name: longName, Kind: "category", File: "relative.mmdb"},
		{ID: "bad/ID"},
		{ID: "follow-up", File: "relative.mmdb"},
	}
	for i := 0; i < 8; i++ {
		databases = append(databases, GeoIPDatabase{ID: fmt.Sprintf("extra-%d", i), File: "/synthetic/geo.mmdb"})
	}
	assertGeoIPDiagnostics(t, GeoIP{
		URL: "https://geo.example.test/legacy.mmdb", Databases: databases, DownloadVia: "missing-tunnel",
	},
		"geoip: url and file are replaced by geoip.databases",
		"geoip.databases: at most 12 databases",
		`geoip.databases[1] "bad/ID": id requires lowercase Latin letters, digits and hyphens, up to 40 characters`,
		`geoip.databases[1] "bad/ID": name is longer than 64 characters`,
		`geoip.databases[1] "bad/ID": kind can only be "category"`,
		`geoip.databases[1] "bad/ID": set either url or file`,
		`geoip.databases[2] "dbip": duplicate id`,
		`geoip.databases[2] "dbip": name is longer than 64 characters`,
		`geoip.databases[2] "dbip": built-in databases cannot change name, kind, url or file`,
		`geoip.databases[3] "bad/ID": id requires lowercase Latin letters, digits and hyphens, up to 40 characters`,
		`geoip.databases[3] "bad/ID": set either url or file`,
		`geoip.databases[4] "follow-up": file must be an absolute path`,
		`geoip.download_via: unknown connection "missing-tunnel"`,
	)
}

func TestGeoIPValidateRegressionLimits(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		assertGeoIPDiagnostics(t, GeoIP{})
	})
	t.Run("exact limits", func(t *testing.T) {
		databases := []GeoIPDatabase{
			{ID: "dbip", Enabled: true},
			{ID: "7" + strings.Repeat("a", 38) + "-", Name: strings.Repeat("\u00e9", 64), File: "/synthetic/geo.mmdb"},
		}
		for i := 0; i < 10; i++ {
			databases = append(databases, GeoIPDatabase{ID: fmt.Sprintf("extra-%d", i), File: "/synthetic/geo.mmdb"})
		}
		assertGeoIPDiagnostics(t, GeoIP{Databases: databases})
	})
	t.Run("ID shape", func(t *testing.T) {
		assertGeoIPDiagnostics(t, GeoIP{Databases: []GeoIPDatabase{
			{ID: "", File: "/synthetic/geo.mmdb"},
			{ID: "-name", File: "/synthetic/geo.mmdb"},
			{ID: "Upper", File: "/synthetic/geo.mmdb"},
			{ID: strings.Repeat("a", 41), File: "/synthetic/geo.mmdb"},
		}},
			`geoip.databases[0] "": id requires lowercase Latin letters, digits and hyphens, up to 40 characters`,
			`geoip.databases[1] "-name": id requires lowercase Latin letters, digits and hyphens, up to 40 characters`,
			`geoip.databases[2] "Upper": id requires lowercase Latin letters, digits and hyphens, up to 40 characters`,
			`geoip.databases[3] "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa": id requires lowercase Latin letters, digits and hyphens, up to 40 characters`,
		)
	})
	t.Run("legacy file alone", func(t *testing.T) {
		assertGeoIPDiagnostics(t, GeoIP{File: "/synthetic/legacy.mmdb"},
			"geoip: url and file are replaced by geoip.databases")
	})
}

func TestGeoIPValidateRegressionBuiltinFields(t *testing.T) {
	for _, tc := range []struct {
		name string
		db   GeoIPDatabase
	}{
		{"name", GeoIPDatabase{Name: "Custom name"}},
		{"kind", GeoIPDatabase{Kind: "category"}},
		{"URL", GeoIPDatabase{URL: "https://geo.example.test/db.mmdb"}},
		{"file", GeoIPDatabase{File: "/synthetic/geo.mmdb"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := tc.db
			db.ID = "dbip"
			assertGeoIPDiagnostics(t, GeoIP{Databases: []GeoIPDatabase{db}},
				`geoip.databases[0] "dbip": built-in databases cannot change name, kind, url or file`)
		})
	}
}

func TestGeoIPValidateRegressionCustomSource(t *testing.T) {
	const httpsError = "requires an HTTPS URL without user name or password"
	https := "https://geo.example.test:443/db-{month}.mmdb.gz?format=mmdb"
	for _, tc := range []struct {
		name string
		db   GeoIPDatabase
		want string
	}{
		{"HTTPS month template", GeoIPDatabase{URL: https}, ""},
		{"absolute path", GeoIPDatabase{File: "/synthetic/geo.mmdb", Kind: "category"}, ""},
		{"neither", GeoIPDatabase{}, "set either url or file"},
		{"both", GeoIPDatabase{URL: https, File: "/synthetic/geo.mmdb"}, "set either url or file"},
		{"relative path", GeoIPDatabase{File: "synthetic/geo.mmdb"}, "file must be an absolute path"},
		{"invalid kind", GeoIPDatabase{URL: https, Kind: "country"}, `kind can only be "category"`},
		{"malformed URL", GeoIPDatabase{URL: "https://geo.example.test/%ZZ"}, httpsError},
		{"HTTP", GeoIPDatabase{URL: "http://geo.example.test/db.mmdb"}, httpsError},
		{"hostless URL", GeoIPDatabase{URL: "https:///db.mmdb"}, httpsError},
		{"port without a host", GeoIPDatabase{URL: "https://:443/db.mmdb"}, httpsError},
		{"username only", GeoIPDatabase{URL: "https://placeholder@geo.example.test/db.mmdb"}, httpsError},
		{"empty user info", GeoIPDatabase{URL: "https://@geo.example.test/db.mmdb"}, httpsError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := tc.db
			db.ID = "custom-db"
			g := GeoIP{Databases: []GeoIPDatabase{db}}
			if tc.want == "" {
				assertGeoIPDiagnostics(t, g)
			} else {
				assertGeoIPDiagnostics(t, g, `geoip.databases[0] "custom-db": `+tc.want)
			}
		})
	}
}
