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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGeoSourceKindAndOpenError(t *testing.T) {
	urlDB := model.GeoIPDatabase{ID: "custom", URL: "https://geo.example/db.mmdb"}
	require.NotNil(t, GeoSource(urlDB), "URL database should have a source")
	localDB := model.GeoIPDatabase{ID: "local", File: "/synthetic/local.mmdb"}
	require.Nil(t, GeoSource(localDB), "local database source")
	require.Equal(t, geoip.KindCountry, GeoKind(model.GeoIPDatabase{}), "GeoKind(default)")
	require.Equal(t, geoip.KindCategory, GeoKind(model.GeoIPDatabase{Kind: model.GeoIPKindCategory}), "GeoKind(category)")
	require.Equal(t, "database not downloaded yet", GeoOpenError(urlDB, fs.ErrNotExist), "GeoOpenError(missing remote)")
	got := GeoOpenError(localDB, geoip.ErrInvalidTree)
	require.True(t, strings.HasPrefix(got, "database failed validation: "), "GeoOpenError(invalid tree) = %q", got)
	require.Equal(t, "database failed to open: boom", GeoOpenError(localDB, errors.New("boom")), "GeoOpenError(generic)")
}

func TestAdoptLegacyGeoAndPruneGeo(t *testing.T) {
	dir := t.TempDir()
	store := &geoip.Store{Dir: dir}
	legacy := LegacyGeoPath(dir)
	require.NoError(t, geoiptest.WriteTestDB(legacy, map[string]string{"192.0.2.0/24": "FI"}))

	dbs := []model.GeoIPDatabase{
		{ID: "disabled", URL: "https://geo.example/a.mmdb", Enabled: false},
		{ID: "cat", Kind: model.GeoIPKindCategory, URL: "https://geo.example/c.mmdb", Enabled: true},
		{ID: "primary", URL: "https://geo.example/p.mmdb", Enabled: true},
	}
	id, err := AdoptLegacyGeo(store, dbs)
	require.NoError(t, err)
	require.Equal(t, "primary", id)
	_, err = os.Stat(store.Path("primary"))
	require.NoError(t, err, "migrated file missing")
	_, err = os.Stat(legacy)
	require.ErrorIs(t, err, os.ErrNotExist, "legacy file still present after migration")

	// PruneGeo retains configured IDs and any local file pointing inside store.Dir, while deleting managed orphans and unused legacy.
	for _, id := range []string{"orphan", "shared"} {
		require.NoError(t, os.WriteFile(store.Path(id), []byte("x"), 0o600))
		require.NoError(t, os.WriteFile(filepath.Join(dir, id+".json"), []byte("{}"), 0o600))
	}
	require.NoError(t, os.WriteFile(legacy, []byte("x"), 0o600))
	PruneGeo(store, []model.GeoIPDatabase{
		{ID: "primary", URL: "https://geo.example/p.mmdb", Enabled: true},
		{ID: "local-ref", File: filepath.Join(dir, "shared.mmdb"), Enabled: true},
	})
	_, err = os.Stat(store.Path("orphan"))
	assert.ErrorIs(t, err, os.ErrNotExist, "orphan database was not pruned")
	_, err = os.Stat(filepath.Join(dir, "orphan.json"))
	assert.ErrorIs(t, err, os.ErrNotExist, "orphan state file was not pruned")
	_, err = os.Stat(legacy)
	assert.ErrorIs(t, err, os.ErrNotExist, "unreferenced legacy database was not pruned")
	for _, keep := range []string{"primary", "shared"} {
		_, err := os.Stat(store.Path(keep))
		assert.NoError(t, err, "expected %s to remain after prune", keep)
	}
}
