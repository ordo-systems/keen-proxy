package daemon

import (
	"errors"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestReloadGeoKeepsFirstInvalidTreePerKind(t *testing.T) {
	dir := t.TempDir()
	shared, malformed, good := filepath.Join(dir, "shared.mmdb"), filepath.Join(dir, "malformed.mmdb"), filepath.Join(dir, "good.mmdb")
	writeSharedTreeMMDB(t, shared)
	raw, err := os.ReadFile(shared)
	if err != nil {
		t.Fatal(err)
	}
	// Reuse the synthetic metadata and data from the shared-tree fixture.
	// Change only the root's left pointer to 10000 (a 24-bit record offset
	// past all data), as in geoip's malformed-traversal fixture.
	copy(raw[:3], []byte{0, 0x27, 0x10})
	if err := os.WriteFile(malformed, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	writeGeo(t, good, map[string]string{"192.0.2.0/24": "FI"})

	checkFixture := func(path string, sharedTree bool) string {
		t.Helper()
		db, err := geoip.Open(path)
		if err != nil {
			t.Fatalf("fixture must open before tree validation: %v", err)
		}
		defer db.Close()
		err = db.CheckTree(t.Context())
		if !errors.Is(err, geoip.ErrInvalidTree) || errors.Is(err, geoip.ErrTooManyNetworks) != sharedTree {
			t.Fatalf("%s tree error = %v; want invalid tree, shared=%t", filepath.Base(path), err, sharedTree)
		}
		return err.Error()
	}
	sharedError := checkFixture(shared, true)
	malformedError := checkFixture(malformed, false)
	if sharedError == malformedError {
		t.Fatal("invalid trees must expose distinguishable diagnostics")
	}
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
				if !errors.Is(got, geoip.ErrInvalidTree) || got.Error() != want {
					t.Errorf("%s first tree error = %v; want %q", kind, got, want)
				}
			}
			checkFirst("country", d.geo.countryErr, tt.countryErr)
			checkFirst("category", d.geo.categoryErr, tt.catsErr)
			if !maps.Equal(d.geo.invalid, wantInvalid) {
				t.Errorf("invalid databases = %v; want %v", d.geo.invalid, wantInvalid)
			}
			if len(d.geo.errs) != 5 || !strings.HasPrefix(d.geo.errs["missing"], "database failed to open: ") {
				t.Errorf("expected exactly four tree errors and one open error: %v", d.geo.errs)
			}
			for _, id := range []string{"country-shared", "country-malformed", "category-shared", "category-malformed"} {
				want := malformedError
				if strings.HasSuffix(id, "-shared") {
					want = sharedError
				}
				if got := d.geo.errs[id]; got != "database failed validation: "+want {
					t.Errorf("%s diagnostic = %q; want its own tree error %q", id, got, want)
				}
			}
			if got := d.geo.set.Members(); len(got) != 1 || got[0].ID != "country-good" {
				t.Errorf("loaded country databases = %v; want only country-good", got)
			}
			if got := d.geo.cats.Members(); len(got) != 1 || got[0].ID != "category-good" {
				t.Errorf("loaded category databases = %v; want only category-good", got)
			}
		})
	}
}
