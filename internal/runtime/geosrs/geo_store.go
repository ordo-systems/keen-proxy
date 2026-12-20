package geosrs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

// GeoSource returns the download source for db, or nil for local files.
func GeoSource(db model.GeoIPDatabase) geoip.Source {
	if b, ok := geoip.FindBuiltin(db.ID); ok {
		return b.Source
	}
	if db.URL != "" {
		return geoip.URLSource{URL: db.URL}
	}
	return nil
}

// GeoOpenError formats a user-facing reason why db could not be opened.
func GeoOpenError(db model.GeoIPDatabase, err error) string {
	if GeoSource(db) != nil && errors.Is(err, fs.ErrNotExist) {
		return "database not downloaded yet"
	}
	if errors.Is(err, geoip.ErrInvalidTree) {
		return "database failed validation: " + err.Error()
	}
	return "database failed to open: " + err.Error()
}

// GeoKind returns the API kind string ("country" or "category") for db.
func GeoKind(db model.GeoIPDatabase) string {
	if db.IsCategory() {
		return geoip.KindCategory
	}
	return geoip.KindCountry
}

// LegacyGeoPath returns the legacy single-database country.mmdb path inside dir.
func LegacyGeoPath(dir string) string {
	return filepath.Join(dir, "country.mmdb")
}

// AdoptLegacyGeo migrates a valid legacy country.mmdb into the first enabled
// downloadable country database when no local database references it and the
// destination does not already exist. It returns the target database ID when a
// migration was attempted, along with any rename error.
func AdoptLegacyGeo(store *geoip.Store, dbs []model.GeoIPDatabase) (string, error) {
	legacy := LegacyGeoPath(store.Dir)
	g, err := geoip.Open(legacy)
	if err != nil {
		return "", nil
	}
	g.Close()
	for _, db := range dbs {
		if db.File != "" && filepath.Clean(db.File) == legacy {
			return "", nil // a local database still uses the file in place
		}
	}
	for _, db := range dbs {
		if !db.Enabled || db.IsCategory() || db.File != "" || GeoSource(db) == nil {
			continue
		}
		if path := store.Path(db.ID); !fileExists(path) {
			return db.ID, os.Rename(legacy, path)
		}
		return "", nil
	}
	return "", nil
}

// PruneGeo removes downloads for deleted databases and deletes the legacy
// country.mmdb unless a local database still points at it.
func PruneGeo(store *geoip.Store, dbs []model.GeoIPDatabase) {
	keep := map[string]bool{}
	legacy := LegacyGeoPath(store.Dir)
	inUse := false
	for _, db := range dbs {
		keep[db.ID] = true
		file := filepath.Clean(db.File)
		inUse = inUse || file == legacy
		// A local entry may point at a file downloaded under another ID.
		if id, ok := strings.CutSuffix(file, ".mmdb"); ok && db.File != "" && filepath.Dir(file) == filepath.Clean(store.Dir) {
			keep[filepath.Base(id)] = true
		}
	}
	if len(dbs) == 0 {
		return
	}
	store.Prune(keep)
	if !inUse {
		os.Remove(legacy)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
