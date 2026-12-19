package daemon

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"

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
		if err != nil || got.Country != wantCountry || got.Database != country.ID ||
			!slices.Equal(got.Categories, []string{wantCategory}) {
			t.Fatalf("lookup = %+v (%v), want country %q and category %q", got, err, wantCountry, wantCategory)
		}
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
	if oldCountries.Len() != 0 || oldCategories.Len() != 0 {
		t.Fatalf("reload left members in the previous country/category sets: %d/%d", oldCountries.Len(), oldCategories.Len())
	}
	checkLookup("FI", "BRAVO")

	rows := d.GeoDatabases()
	if len(rows) != 3 || rows[0].ID != missing.ID || rows[0].Loaded || rows[0].Present ||
		!strings.HasPrefix(rows[0].Error, "database failed to open: ") || !strings.Contains(rows[0].Error, "absent.mmdb") ||
		rows[1].ID != country.ID || !rows[1].Loaded || rows[1].Error != "" ||
		rows[2].ID != category.ID || !rows[2].Loaded || rows[2].Error != "" {
		t.Fatalf("want first local failure followed by both loaded replacements, got %+v", rows)
	}
}
