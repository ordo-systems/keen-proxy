package daemon

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestReloadGeoKeepsFirstInvalidTreePerKind(t *testing.T) {
	dir := t.TempDir()
	shared, malformed, good := filepath.Join(dir, "shared.mmdb"), filepath.Join(dir, "malformed.mmdb"), filepath.Join(dir, "good.mmdb")
	writeSharedTreeMMDB(t, shared)
	raw, err := os.ReadFile(shared)
	require.NoError(t, err)
	// Reuse the synthetic metadata and data from the shared-tree fixture.
	// Change only the root's left pointer to 10000 (a 24-bit record offset
	// past all data), as in geoip's malformed-traversal fixture.
	copy(raw[:3], []byte{0, 0x27, 0x10})
	require.NoError(t, os.WriteFile(malformed, raw, 0o600))
	writeGeo(t, good, map[string]string{"192.0.2.0/24": "FI"})

	checkFixture := func(path string, sharedTree bool) string {
		t.Helper()
		db, err := geoip.Open(path)
		require.NoError(t, err, "fixture must open before tree validation")
		defer db.Close()
		err = db.CheckTree(t.Context())
		require.ErrorIs(t, err, geoip.ErrInvalidTree, "%s tree error", filepath.Base(path))
		if sharedTree {
			require.ErrorIs(t, err, geoip.ErrTooManyNetworks, "%s tree error", filepath.Base(path))
		} else {
			require.NotErrorIs(t, err, geoip.ErrTooManyNetworks, "%s tree error", filepath.Base(path))
		}
		return err.Error()
	}
	sharedError := checkFixture(shared, true)
	malformedError := checkFixture(malformed, false)
	require.NotEqual(t, sharedError, malformedError, "invalid trees must expose distinguishable diagnostics")
	t.Logf("synthetic tree errors: shared=%q malformed=%q", sharedError, malformedError)
	cat := model.GeoIPKindCategory
	dbs := []model.GeoIPDatabase{
		{ID: "disabled", File: malformed},
		{ID: "country-shared", File: shared, Enabled: true},
		{ID: "category-malformed", File: malformed, Kind: cat, Enabled: true},
		{ID: "missing", File: filepath.Join(dir, "missing.mmdb"), Enabled: true},
		{ID: "country-malformed", File: malformed, Enabled: true},
		{ID: "category-shared", File: shared, Kind: cat, Enabled: true},
		{ID: "country-good", File: good, Enabled: true},
		{ID: "category-good", File: good, Kind: cat, Enabled: true},
	}
	wantInvalid := map[string]bool{"country-shared": true, "country-malformed": true, "category-shared": true, "category-malformed": true}
	d := &Daemon{log: slog.New(slog.DiscardHandler)}
	t.Cleanup(func() { d.geo.set.Close(); d.geo.cats.Close() })
	for _, tt := range []struct {
		name                string
		reverse             bool
		countryErr, catsErr string
	}{
		{"mixed", false, sharedError, malformedError},
		{"reversed", true, malformedError, sharedError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			order := slices.Clone(dbs)
			if tt.reverse {
				slices.Reverse(order)
			}
			d.mu.Lock()
			d.reloadGeoLocked(&model.Config{GeoIP: model.GeoIP{Databases: order}})
			d.mu.Unlock()
			checkFirst := func(kind string, got error, want string) {
				t.Helper()
				assert.ErrorIs(t, got, geoip.ErrInvalidTree, "%s first tree error", kind)
				assert.EqualError(t, got, want, "%s first tree error", kind)
			}
			checkFirst("country", d.geo.countryErr, tt.countryErr)
			checkFirst("category", d.geo.categoryErr, tt.catsErr)
			assert.Equal(t, wantInvalid, d.geo.invalid, "invalid databases")
			assert.Len(t, d.geo.errs, 5, "expected exactly four tree errors and one open error: %v", d.geo.errs)
			assert.True(t, strings.HasPrefix(d.geo.errs["missing"], "database failed to open: "), "missing error: %v", d.geo.errs)
			for _, id := range []string{"country-shared", "country-malformed", "category-shared", "category-malformed"} {
				want := malformedError
				if strings.HasSuffix(id, "-shared") {
					want = sharedError
				}
				assert.Equal(t, "database failed validation: "+want, d.geo.errs[id], "%s diagnostic", id)
			}
			if got := d.geo.set.Members(); assert.Len(t, got, 1, "loaded country databases = %v; want only country-good", got) {
				assert.Equal(t, "country-good", got[0].ID)
			}
			if got := d.geo.cats.Members(); assert.Len(t, got, 1, "loaded category databases = %v; want only category-good", got) {
				assert.Equal(t, "category-good", got[0].ID)
			}
		})
	}
}
