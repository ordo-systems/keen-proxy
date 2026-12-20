package geosrs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip/geoiptest"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestGeoSourceKindAndOpenError(t *testing.T) {
	urlDB := model.GeoIPDatabase{ID: "custom", URL: "https://geo.example/db.mmdb"}
	if src := GeoSource(urlDB); src == nil {
		t.Fatal("URL database should have a source")
	}
	localDB := model.GeoIPDatabase{ID: "local", File: "/synthetic/local.mmdb"}
	if src := GeoSource(localDB); src != nil {
		t.Fatalf("local database source = %v; want nil", src)
	}
	if got := GeoKind(model.GeoIPDatabase{}); got != geoip.KindCountry {
		t.Fatalf("GeoKind(default) = %q; want %q", got, geoip.KindCountry)
	}
	if got := GeoKind(model.GeoIPDatabase{Kind: model.GeoIPKindCategory}); got != geoip.KindCategory {
		t.Fatalf("GeoKind(category) = %q; want %q", got, geoip.KindCategory)
	}
	if got := GeoOpenError(urlDB, fs.ErrNotExist); got != "database not downloaded yet" {
		t.Fatalf("GeoOpenError(missing remote) = %q", got)
	}
	if got := GeoOpenError(localDB, geoip.ErrInvalidTree); !strings.HasPrefix(got, "database failed validation: ") {
		t.Fatalf("GeoOpenError(invalid tree) = %q", got)
	}
	if got := GeoOpenError(localDB, errors.New("boom")); got != "database failed to open: boom" {
		t.Fatalf("GeoOpenError(generic) = %q", got)
	}
}

func TestAdoptLegacyGeoAndPruneGeo(t *testing.T) {
	dir := t.TempDir()
	store := &geoip.Store{Dir: dir}
	legacy := LegacyGeoPath(dir)
	if err := geoiptest.WriteTestDB(legacy, map[string]string{"192.0.2.0/24": "FI"}); err != nil {
		t.Fatal(err)
	}

	dbs := []model.GeoIPDatabase{
		{ID: "disabled", URL: "https://geo.example/a.mmdb", Enabled: false},
		{ID: "cat", Kind: model.GeoIPKindCategory, URL: "https://geo.example/c.mmdb", Enabled: true},
		{ID: "primary", URL: "https://geo.example/p.mmdb", Enabled: true},
	}
	id, err := AdoptLegacyGeo(store, dbs)
	if err != nil || id != "primary" {
		t.Fatalf("AdoptLegacyGeo = (%q, %v); want (primary, nil)", id, err)
	}
	if _, err := os.Stat(store.Path("primary")); err != nil {
		t.Fatalf("migrated file missing: %v", err)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy file still present after migration: %v", err)
	}

	// PruneGeo retains configured IDs and any local file pointing inside store.Dir, while deleting managed orphans and unused legacy.
	for _, id := range []string{"orphan", "shared"} {
		if err := os.WriteFile(store.Path(id), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(legacy, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	PruneGeo(store, []model.GeoIPDatabase{
		{ID: "primary", URL: "https://geo.example/p.mmdb", Enabled: true},
		{ID: "local-ref", File: filepath.Join(dir, "shared.mmdb"), Enabled: true},
	})
	if _, err := os.Stat(store.Path("orphan")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("orphan database was not pruned: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "orphan.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("orphan state file was not pruned: %v", err)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unreferenced legacy database was not pruned: %v", err)
	}
	for _, keep := range []string{"primary", "shared"} {
		if _, err := os.Stat(store.Path(keep)); err != nil {
			t.Errorf("expected %s to remain after prune: %v", keep, err)
		}
	}
}
