package daemon

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestGeoReloadRetiresBothOwnedSetsAfterLocalOpenFailure(t *testing.T) {
	dir := t.TempDir()
	const subnet = "192.0.2.0/24"
	addr := netip.MustParseAddr("192.0.2.1")
	fixture := func(id, filename, kind, value string) model.GeoIPDatabase {
		t.Helper()
		path := filepath.Join(dir, filename)
		writeGeoPublicationFixture(t, path, map[string]string{subnet: value})
		return model.GeoIPDatabase{ID: id, File: path, Kind: kind, Enabled: true}
	}
	country := fixture("country-fixture", "older-country.mmdb", "", "US")
	category := fixture("category-fixture", "older-category.mmdb", model.GeoIPKindCategory, "ALPHA")
	d := geoPublicationSnapshotDaemon(t, country, category)
	reload := func(cfg *model.Config) (*geoip.Set, *geoip.Set) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.cfg = cfg
		d.reloadGeoLocked(cfg)
		return d.geo.set, d.geo.cats
	}
	checkLookup := func(wantCountry, wantCategory string) {
		t.Helper()
		got, err := d.LookupGeo(addr, "")
		require.NoError(t, err, "lookup")
		require.Equal(t, wantCountry, got.Country)
		require.Equal(t, country.ID, got.Database)
		require.Equal(t, []string{wantCategory}, got.Categories)
	}

	oldCountries, oldCategories := reload(d.cfg)
	t.Cleanup(oldCountries.Close)
	t.Cleanup(oldCategories.Close)
	checkLookup("US", "ALPHA")

	missing := model.GeoIPDatabase{ID: "missing-local", File: filepath.Join(dir, "absent.mmdb"), Enabled: true}
	reload(&model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		missing,
		fixture(country.ID, "newer-country.mmdb", "", "FI"),
		fixture(category.ID, "newer-category.mmdb", model.GeoIPKindCategory, "BRAVO"),
	}}})
	require.Zero(t, oldCountries.Len(), "reload left members in the previous country set")
	require.Zero(t, oldCategories.Len(), "reload left members in the previous category set")
	checkLookup("FI", "BRAVO")

	rows := d.GeoDatabases()
	require.Len(t, rows, 3, "want first local failure followed by both loaded replacements, got %+v", rows)
	require.Equal(t, missing.ID, rows[0].ID)
	require.False(t, rows[0].Loaded)
	require.False(t, rows[0].Present)
	require.True(t, strings.HasPrefix(rows[0].Error, "database failed to open: "), "rows[0].Error = %q", rows[0].Error)
	require.Contains(t, rows[0].Error, "absent.mmdb")
	require.Equal(t, country.ID, rows[1].ID)
	require.True(t, rows[1].Loaded)
	require.Empty(t, rows[1].Error)
	require.Equal(t, category.ID, rows[2].ID)
	require.True(t, rows[2].Loaded)
	require.Empty(t, rows[2].Error)
}
