package model

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestGeoIPDefaultsPreserveSourcePriority(t *testing.T) {
	const catalogURL = "https://download.db-ip.com/free/dbip-country-lite-{month}.mmdb.gz"
	const customURL = "https://geo.example/db-{month}.mmdb.gz"
	const customFile = "/synthetic/local.mmdb"
	disabledTail := []GeoIPDatabase{
		{ID: "ip-location-db"},
		{ID: "loyalsoldier"},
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
