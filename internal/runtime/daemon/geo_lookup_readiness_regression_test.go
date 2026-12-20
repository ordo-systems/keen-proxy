package daemon

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/geoip"
	"github.com/ordo-systems/keen-proxy/internal/domain/geoip/geoiptest"
	"github.com/ordo-systems/keen-proxy/internal/domain/model"
)

func TestGeoLookupOfflineRegression(t *testing.T) {
	dir := t.TempDir()
	fixture := func(id, prefix, code string) string {
		t.Helper()
		path := filepath.Join(dir, id+".mmdb")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := geoiptest.WriteTestDB(path, map[string]string{prefix: code}); err != nil {
			t.Fatal(err)
		}
		return path
	}
	member := func(id, prefix, code string) geoip.Member {
		t.Helper()
		db, err := geoip.Open(fixture(id, prefix, code))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := db.Close(); err != nil {
				t.Error(err)
			}
		})
		return geoip.Member{ID: id, DB: db}
	}
	const here = "192.0.2.0/24"
	offline := fixture("off", here, "US")
	absent := filepath.Join(dir, "absent.mmdb")
	localMissing := filepath.Join(dir, "local-missing.mmdb")
	cfg := &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
		{ID: "download", URL: "https://geo.invalid/test.mmdb", File: absent, Enabled: true},
		{ID: "cat-z", Kind: model.GeoIPKindCategory, File: absent, Enabled: true},
		{ID: "no-record", File: absent, Enabled: true},
		{ID: "first", Name: "Priority", File: absent, Enabled: true},
		{ID: "cat-dup", Kind: model.GeoIPKindCategory, File: absent, Enabled: true},
		{ID: "second", File: absent, Enabled: true},
		{ID: "cat-a", Kind: model.GeoIPKindCategory, File: absent, Enabled: true},
		{ID: "off", File: offline},
		{ID: "no-file", File: localMissing},
	}}}
	d := &Daemon{
		cfg: cfg,
		geoRuntime: geoRuntime{
			geo: geoState{
				set: geoip.NewSet(
					member("second", here, "DE"),
					member("first", here, "FI"),
					member("no-record", "198.51.100.0/24", "SE"),
				),
				cats: geoip.NewSet(
					member("cat-a", here, "A-LABEL"),
					member("cat-dup", here, "Z-LABEL"),
					member("cat-z", here, "Z-LABEL"),
				),
			},
		},
	}
	ip := netip.MustParseAddr("::ffff:192.0.2.12")
	const normalized = "192.0.2.12"
	empty := GeoLookup{IP: normalized, Results: []GeoLookupResult{}}
	all := GeoLookup{IP: normalized, Country: "FI", Database: "first",
		Categories: []string{"Z-LABEL", "A-LABEL"}, Results: []GeoLookupResult{
			{ID: "download", Name: "download", Enabled: true, Kind: "country", Error: "database not downloaded yet"},
			{ID: "cat-z", Name: "cat-z", Enabled: true, Kind: "category", Country: "Z-LABEL"},
			{ID: "no-record", Name: "no-record", Enabled: true, Kind: "country"},
			{ID: "first", Name: "Priority", Enabled: true, Kind: "country", Country: "FI"},
			{ID: "cat-dup", Name: "cat-dup", Enabled: true, Kind: "category", Country: "Z-LABEL"},
			{ID: "second", Name: "second", Enabled: true, Kind: "country", Country: "DE"},
			{ID: "cat-a", Name: "cat-a", Enabled: true, Kind: "category", Country: "A-LABEL"},
		}}
	check := func(t *testing.T, d *Daemon, id string, want GeoLookup, wantErr string) GeoLookup {
		t.Helper()
		got, err := d.LookupGeo(ip, id)
		message := ""
		if err != nil {
			message = err.Error()
		}
		if message != wantErr || !reflect.DeepEqual(got, want) {
			t.Fatalf("LookupGeo(%q) = (%+v, %v); want (%+v, %q)", id, got, err, want, wantErr)
		}
		return got
	}
	t.Run("all enabled in config order", func(t *testing.T) {
		first := check(t, d, "", all, "")
		first.Results[0].Error = "edited by caller"
		first.Categories[0] = "edited by caller"
		check(t, d, "", all, "")
	})
	t.Run("select disabled file without publishing it", func(t *testing.T) {
		check(t, d, "off", GeoLookup{IP: normalized, Country: "US", Database: "off", Results: []GeoLookupResult{
			{ID: "off", Name: "off", Kind: "country", Country: "US"},
		}}, "")
		check(t, d, "", all, "")
	})
	t.Run("select category without producing a country", func(t *testing.T) {
		check(t, d, "cat-a", GeoLookup{IP: normalized, Categories: []string{"A-LABEL"}, Results: []GeoLookupResult{
			{ID: "cat-a", Name: "cat-a", Enabled: true, Kind: "category", Country: "A-LABEL"},
		}}, "")
	})
	t.Run("local open failure is a result not a selection error", func(t *testing.T) {
		got, err := d.LookupGeo(ip, "no-file")
		if err != nil || len(got.Results) != 1 {
			t.Fatalf("LookupGeo local failure = (%+v, %v)", got, err)
		}
		detail := got.Results[0].Error
		want := GeoLookup{IP: normalized, Results: []GeoLookupResult{{ID: "no-file", Name: "no-file", Kind: "country", Error: detail}}}
		if !strings.HasPrefix(detail, "database failed to open: ") || !strings.Contains(detail, localMissing) || !reflect.DeepEqual(got, want) {
			t.Errorf("LookupGeo local failure = %+v; want a local open diagnostic for no-file", got)
		}
	})
	t.Run("unknown versus not loaded", func(t *testing.T) {
		check(t, d, "unknown", empty, `unknown database "unknown"`)
		check(t, &Daemon{cfg: &model.Config{}}, "", empty, "")
		check(t, &Daemon{}, "unknown", empty, "configuration not loaded")
	})
	t.Run("lookups see whole snapshots during publication", func(t *testing.T) {
		start := make(chan struct{})
		var workers sync.WaitGroup
		unloaded := &model.Config{}
		workers.Go(func() {
			<-start
			for i := range 64 {
				d.mu.Lock()
				if i%2 == 0 {
					d.cfg = unloaded
				} else {
					d.cfg = cfg
				}
				d.mu.Unlock()
			}
		})
		workers.Go(func() {
			<-start
			for range 64 {
				got, err := d.LookupGeo(ip, "")
				if err != nil || !reflect.DeepEqual(got, all) && !reflect.DeepEqual(got, empty) {
					t.Errorf("LookupGeo returned a partial snapshot: (%+v, %v)", got, err)
					return
				}
			}
		})
		close(start)
		workers.Wait()
	})
}

func TestGeoRecoveryReadinessRegression(t *testing.T) {
	country := model.Group{Countries: []string{"FI"}}
	category := model.Group{Categories: []string{"A-LABEL"}}
	both := model.Group{Countries: []string{"FI"}, Categories: []string{"A-LABEL"}}
	failedTree := errors.New("synthetic tree validation failure")
	groups := func(gs ...model.Group) *model.Config { return &model.Config{Groups: gs} }
	for _, tc := range []struct {
		name        string
		cfg         *model.Config
		countryErr  error
		categoryErr error
		want        bool
	}{
		{"unloaded", nil, nil, nil, false},
		{"no requirements", groups(), failedTree, failedTree, true},
		{"non geo group", groups(model.Group{Entries: []string{"example.test"}}), failedTree, failedTree, true},
		{"disabled parent", groups(model.Group{Disabled: true, Countries: []string{"FI"}, Categories: []string{"A-LABEL"}}), failedTree, failedTree, true},
		{"disabled children", groups(model.Group{
			Countries: []string{"FI"}, Categories: []string{"A-LABEL"},
			DisabledCountries: []string{" fi "}, DisabledCategories: []string{" a-label "},
		}), failedTree, failedTree, true},
		{"healthy country only", groups(country), nil, failedTree, true},
		{"healthy category only", groups(category), failedTree, nil, true},
		{"both healthy", groups(both), nil, nil, true},
		{"country error in mixed group", groups(both), failedTree, nil, false},
		{"category error in mixed group", groups(both), nil, failedTree, false},
		{"later country required", groups(category, country), failedTree, nil, false},
		{"later category required", groups(country, category), nil, failedTree, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{geoRuntime: geoRuntime{geo: geoState{countryErr: tc.countryErr, categoryErr: tc.categoryErr}}}
			d.mu.Lock()
			defer d.mu.Unlock()
			if got := d.geoRecoveryReadyLocked(tc.cfg); got != tc.want {
				t.Errorf("geo recovery readiness = %t; want %t", got, tc.want)
			}
		})
	}
}
