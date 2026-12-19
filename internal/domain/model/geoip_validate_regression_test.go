package model

import (
	"fmt"
	"strings"
	"testing"
)

func assertGeoIPDiagnostics(t *testing.T, g GeoIP, want ...string) {
	t.Helper()
	cfg := Config{Failover: Failover{URL: "https://health.example.test/check"}}
	cfg.Defaults()
	cfg.API.TokenFile = "/synthetic/panel-token"
	// Validate the supplied settings without Defaults migrating or appending to them.
	cfg.GeoIP = g
	err := cfg.Validate()
	if len(want) == 0 {
		if err != nil {
			t.Errorf("valid GeoIP settings rejected: %v", err)
		}
		return
	}
	wantText := "invalid configuration:\n  " + strings.Join(want, "\n  ")
	if err == nil || err.Error() != wantText {
		t.Errorf("GeoIP diagnostics:\n got: %v\nwant: %s", err, wantText)
	}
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
