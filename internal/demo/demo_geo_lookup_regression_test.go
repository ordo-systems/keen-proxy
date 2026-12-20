package demo

import (
	"net/netip"
	"testing"

	"github.com/ordo-systems/keen-proxy/internal/domain/model"
	"github.com/ordo-systems/keen-proxy/internal/runtime/daemon"
	"github.com/stretchr/testify/require"
)

func TestDemoGeoLookupPreservesSelectionAndPriority(t *testing.T) {
	// This is a query key in the built-in synthetic table, not a network target.
	const ip = "185.199.108.1"
	mapped := netip.MustParseAddr("::ffff:" + ip)
	d := &Demo{
		cfg: &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
			{ID: "not-fetched", Enabled: true},
			{ID: "cat-remote", Kind: model.GeoIPKindCategory, Enabled: true},
			{ID: "disabled", File: "demo-disabled.mmdb"},
			{ID: "first", Name: "Priority", Enabled: true, File: "demo-country.mmdb"},
			{ID: "second", Enabled: true},
			{ID: "cat-local", Kind: model.GeoIPKindCategory, Enabled: true, File: "demo-category.mmdb"},
		}}},
		geoFetched: map[string]bool{"cat-remote": true, "second": true},
	}
	all := daemon.GeoLookup{IP: ip, Country: "NL", Database: "first", Categories: []string{"RU-BLOCKED"},
		Results: []daemon.GeoLookupResult{
			{ID: "not-fetched", Name: "not-fetched", Kind: "country", Enabled: true, Error: "database not downloaded yet"},
			{ID: "cat-remote", Name: "cat-remote", Kind: "category", Enabled: true, Country: "RU-BLOCKED"},
			{ID: "first", Name: "Priority", Kind: "country", Enabled: true, Country: "NL"},
			{ID: "second", Name: "second", Kind: "country", Enabled: true, Country: "NL"},
			{ID: "cat-local", Name: "cat-local", Kind: "category", Enabled: true, Country: "RU-BLOCKED"},
		},
	}
	for _, tt := range []struct {
		name string
		demo *Demo
		ip   netip.Addr
		id   string
		want daemon.GeoLookup
		err  string
	}{
		{"all enabled in configuration order", d, mapped, "", all, ""},
		{"explicit disabled database", d, mapped, "disabled", daemon.GeoLookup{
			IP: ip, Country: "NL", Database: "disabled", Results: []daemon.GeoLookupResult{
				{ID: "disabled", Name: "disabled", Kind: "country", Country: "NL"},
			},
		}, ""},
		{"known database without matching label", d, netip.MustParseAddr("2001:db8::1"), "first", daemon.GeoLookup{
			IP: "2001:db8::1", Results: []daemon.GeoLookupResult{
				{ID: "first", Name: "Priority", Kind: "country", Enabled: true},
			},
		}, ""},
		{"unknown explicit database", d, mapped, "absent", daemon.GeoLookup{IP: ip, Results: []daemon.GeoLookupResult{}}, `unknown database "absent"`},
		{"no databases", &Demo{cfg: &model.Config{}}, mapped, "", daemon.GeoLookup{IP: ip, Results: []daemon.GeoLookupResult{}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.demo.LookupGeo(tt.ip, tt.id)
			if tt.err == "" {
				require.NoError(t, err)
			} else {
				require.EqualError(t, err, tt.err)
			}
			require.Equal(t, tt.want, got)
		})
	}
	t.Run("returned results are detached", func(t *testing.T) {
		got, err := d.LookupGeo(mapped, "")
		require.NoError(t, err, "lookup before caller edits")
		require.NotEmpty(t, got.Results, "lookup before caller edits")
		require.NotEmpty(t, got.Categories, "lookup before caller edits")
		got.Results[0].Error = "caller change"
		got.Categories[0] = "caller change"
		again, err := d.LookupGeo(mapped, "")
		require.NoError(t, err, "lookup after caller edits")
		require.Equal(t, all, again, "lookup after caller edits")
	})
}

func TestDemoGeoLookupSharesAvailabilitySafely(t *testing.T) {
	d := &Demo{
		cfg: &model.Config{GeoIP: model.GeoIP{Databases: []model.GeoIPDatabase{
			{ID: "loaded", Enabled: true},
			{ID: "to-load", Enabled: true},
		}}},
		geoFetched: map[string]bool{"loaded": true},
	}
	ip := netip.MustParseAddr("185.199.108.1")
	check := func(t *testing.T, id string) {
		t.Helper()
		got, err := d.LookupGeo(ip, id)
		require.NoError(t, err, "lookup of %q", id)
		require.Equal(t, "NL", got.Country, "lookup of %q", id)
		require.Equal(t, id, got.Database, "lookup of %q", id)
	}
	t.Run("concurrent availability", func(t *testing.T) {
		t.Run("lookup", func(t *testing.T) {
			t.Parallel()
			check(t, "loaded")
		})
		t.Run("mark available", func(t *testing.T) {
			t.Parallel()
			require.NoError(t, d.UpdateGeo(t.Context(), "to-load"))
			check(t, "to-load")
		})
	})
}
